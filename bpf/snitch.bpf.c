// snitchd: egress control at connect() time, in the kernel (BPF LSM).
//
// Fail-safe by construction, in this order:
//   kill switch  (pinned map "kill", flippable with bpftool from a serial console)  -> allow all
//   heartbeat    (the daemon writes a timestamp; stale for HEARTBEAT_MAX_NS)         -> allow all
//   local net    (RFC 1918, link-local, loopback; not a rule, cannot be deleted)      -> allow
//   rules        (program + destination prefix + proto/port -> allow/deny)
//   default      (monitor: allow and report; enforce: deny and report)
// Egress only: nothing here looks at accept() or inbound traffic.
//
// The process trace on each event (fill_trace, desktop-split 6.1) informs only: it runs after
// the verdict is fixed and only on a reserved record, and no rule and no verdict reads it. It
// is not verified on a kernel yet: compiling under -Werror proves the source and the ABI test
// the object's BTF; the verifier is the first gate, and the first load is the operator's root
// check of task 3.4.
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#include "contract.h"
#include "rules_abi.h"

#define AF_INET 2
#define AF_INET6 10
#define EPERM 1
#define HEARTBEAT_MAX_NS (15ULL * 1000000000ULL)

#define MODE_MONITOR 0
#define MODE_ENFORCE 1

enum verdict {
	V_ALLOW_MONITOR = 0,  // no rule, monitor mode
	V_ALLOW_RULE    = 1,
	V_DENY_RULE     = 2,
	V_DENY_DEFAULT  = 3,  // no rule, enforce mode
	V_ALLOW_LOCAL   = 4,
	V_ALLOW_STALE   = 5,  // heartbeat stale: fail open
	V_ALLOW_KILL    = 6,  // kill switch
};

char LICENSE[] SEC("license") = "GPL";

// One ancestor of the connecting process (the trace, desktop-split 6.1): its process id and
// the identity of its executable, the two numbers the programs map is keyed by. 16 bytes, a
// layout the daemon's decoder reads.
struct trace_slot {
	__u32 pid;      // the ancestor's process id (tgid)
	__u32 exe_dev;  // executable's superblock device, the dev of exe_key and event
	__u64 exe_ino;  // executable's inode number; both 0 for a task without an executable file
};

// The trace's fixed depth: the ancestors one event records at most (documented, 6.1), and the
// loop bound of fill_trace().
#define TRACE_DEPTH 8

struct event {
	__u32 pid;
	__u32 ppid;
	__u64 exe_ino;
	__u32 exe_dev;
	__u32 program;     // id from the programs map, 0 = unknown
	__u8  addr[16];    // v4 in addr[0..3]
	__u16 dport;
	__u8  family;
	__u8  proto;
	__u8  verdict;
	__u8  hook;        // 0 connect, 1 sendmsg (unconnected UDP)
	char  comm[16];
	__u32 rule;        // id of the rule that decided, 0 = none
	__u64 cookie;      // socket cookie: joins the decision with the bytes counted on egress
	char  path[256];   // exe path (bpf_d_path): only for unknown programs or with WANT_PATH
	struct trace_slot trace[TRACE_DEPTH]; // the ancestors, nearest first (fill_trace); all 0 without a trace
	__u8  trace_len;   // slots of trace the kernel filled, 0..TRACE_DEPTH
	__u8  trace_cut;   // 1: the chain goes on above the last slot (6.3)
	__u8  pad[6];      // zero: the reserve does not clear a record, fill_trace writes every byte
};

struct exe_key {
	__u64 ino;
	__u32 dev;
	__u32 pad;
};

#define FLAG_WANT_PATH 1  // daemon asks for the exe path on every event (learning mode)

struct control_state {
	__u64 heartbeat_ns;
	__u32 mode;
	__u32 flags;
};

// Per-socket egress counters, keyed by the socket cookie; the daemon reads, never writes.
struct byte_count {
	__u64 bytes;
	__u64 pkts;
	__u64 last_ns;
};

// The daemon's view (bpf2go mirrors these in Go): a change here means regenerating the
// bindings and updating the Go side with it.
CONTRACT_SIZE(struct event, 472);
CONTRACT_OFFSET(struct event, pid, 0);
CONTRACT_OFFSET(struct event, ppid, 4);
CONTRACT_OFFSET(struct event, exe_ino, 8);
CONTRACT_OFFSET(struct event, exe_dev, 16);
CONTRACT_OFFSET(struct event, program, 20);
CONTRACT_OFFSET(struct event, addr, 24);
CONTRACT_OFFSET(struct event, dport, 40);
CONTRACT_OFFSET(struct event, family, 42);
CONTRACT_OFFSET(struct event, proto, 43);
CONTRACT_OFFSET(struct event, verdict, 44);
CONTRACT_OFFSET(struct event, hook, 45);
CONTRACT_OFFSET(struct event, comm, 46);
CONTRACT_OFFSET(struct event, rule, 64);
CONTRACT_OFFSET(struct event, cookie, 72);
CONTRACT_OFFSET(struct event, path, 80);
CONTRACT_OFFSET(struct event, trace, 336);
CONTRACT_OFFSET(struct event, trace_len, 464);
CONTRACT_OFFSET(struct event, trace_cut, 465);
CONTRACT_OFFSET(struct event, pad, 466);

CONTRACT_SIZE(struct trace_slot, 16);
CONTRACT_OFFSET(struct trace_slot, pid, 0);
CONTRACT_OFFSET(struct trace_slot, exe_dev, 4);
CONTRACT_OFFSET(struct trace_slot, exe_ino, 8);

CONTRACT_SIZE(struct exe_key, 16);
CONTRACT_OFFSET(struct exe_key, ino, 0);
CONTRACT_OFFSET(struct exe_key, dev, 8);
CONTRACT_OFFSET(struct exe_key, pad, 12);

CONTRACT_SIZE(struct control_state, 16);
CONTRACT_OFFSET(struct control_state, heartbeat_ns, 0);
CONTRACT_OFFSET(struct control_state, mode, 8);
CONTRACT_OFFSET(struct control_state, flags, 12);

CONTRACT_SIZE(struct byte_count, 24);
CONTRACT_OFFSET(struct byte_count, bytes, 0);
CONTRACT_OFFSET(struct byte_count, pkts, 8);
CONTRACT_OFFSET(struct byte_count, last_ns, 16);

const struct event *unused_event __attribute__((unused));
const struct trace_slot *unused_trace_slot __attribute__((unused));
const struct byte_count *unused_byte_count __attribute__((unused));
const struct rule_key *unused_rule_key __attribute__((unused));
const struct exe_key *unused_exe_key __attribute__((unused));
const struct control_state *unused_control __attribute__((unused));
const struct rule_val *unused_rule_val __attribute__((unused));

// 2 MiB, about 4400 records. Doubled with the trace (the record grew from 336 to 472 bytes,
// desktop-split 6.1): before, 1 MiB held about 3100 of the shorter records. The larger ring is
// what keeps events from being lost more often than before under the same load (5.5).
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 21);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct exe_key);
	__type(value, __u32);
} programs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 65536);
	__type(key, struct rule_key);
	__type(value, struct rule_val);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct control_state);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} control SEC(".maps");

// Separate, pinned, one u32: `bpftool map update pinned /sys/fs/bpf/snitch/kill key 0 0 0 0 value 1 0 0 0`
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} kill SEC(".maps");

// Not pinned: counters mean nothing without the daemon that reads them. LRU: a socket that
// stops sending ages out on its own; the daemon tolerates a recreated entry.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, struct byte_count);
} bytes SEC(".maps");

// The egress program's counters: the four SS_* before the contracts count what happens on the
// decision path, SC_* count violated runtime contracts, and SS_OWNER_MISS is the daemon's count
// of owner misses, a slot this program never writes (see the member). Index order is ABI, the
// daemon names every slot by index: a new counter goes before SS_MAX, an old one never moves.
enum snitch_stat {          /* index order is ABI */
	SS_DECISIONS = 0,       /* decide() reached the verdict chain */
	SS_ADDR_UNREADABLE,     /* destination could not be read: allowed, no event */
	SS_NO_EXE,              /* no executable file: program 0 */
	SS_EVENT_LOST,          /* ring buffer full: verdict stands, event missing */
	SC_KILL_SLOT,           /* contract: kill slot readable */
	SC_CONTROL_SLOT,        /* contract: control slot readable */
	SC_RULE_VERDICT,        /* contract: a found rule's verdict is 1 or 2 */
	SC_MODE,                /* contract: mode is 0 or 1 */
	/* Owner misses (desktop-split 5.4): parked bytes the daemon could not bind to a program.
	 * A counter, not a contract, and a slot of this map so the status serves one set. Nothing
	 * here writes it: the daemon counts its own misses and serves that count under this name,
	 * so the slot reads zero from this program. Appended after the contracts; no slot moves. */
	SS_OWNER_MISS,
	SS_MAX
};

// The map below has SS_MAX entries and the daemon's name table one name per index: a counter
// added or removed changes this number, the Go table and the bindings together.
CONTRACT_CONST(SS_MAX == 9, "snitch_stats entries == SS_MAX == the daemon's 9 counter names");

// Not pinned: counters mean nothing without the daemon that reads them. Per-CPU: the decision
// path runs on every connect(), and one slot per CPU shares no cache line between CPUs.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SS_MAX);
	__type(key, __u32);
	__type(value, __u64);
} snitch_stats SEC(".maps");

// Count one occurrence. The slot is this CPU's own and the program cannot migrate while it runs,
// so no other CPU writes it and no cache line is shared. The add is still atomic: the hook can
// be preempted on this CPU between a load and a store, and the status reports these as exact
// totals since load (the tap's bump does the same). Counting never decides: a missing slot is
// a lost count, nothing else.
static __always_inline void bump(__u32 stat)
{
	__u64 *n = bpf_map_lookup_elem(&snitch_stats, &stat);
	if (n)
		__sync_fetch_and_add(n, 1);
}

static __always_inline int local_v4(__u32 be)
{
	__u32 a = bpf_ntohl(be);
	return (a >> 24) == 10 || (a >> 24) == 127 || (a >> 20) == 0xac1 /* 172.16/12 */ ||
	       (a >> 16) == 0xc0a8 /* 192.168/16 */ || (a >> 16) == 0xa9fe /* 169.254/16 */;
}

static __always_inline int local_v6(const __u8 *a)
{
	if ((a[0] & 0xfe) == 0xfc) return 1;                  // fc00::/7
	if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) return 1;  // fe80::/10
	__u8 z = 0;
	for (int i = 0; i < 15; i++) z |= a[i];
	return z == 0 && a[15] == 1;                          // ::1
}

static __always_inline struct rule_val *lookup(__u32 program, __u8 family, __u8 proto, __u16 port, const __u8 *addr)
{
	struct rule_key k = {};
	k.prefixlen = 64 + (family == AF_INET ? 32 : 128);
	k.family = family;
	__builtin_memcpy(k.addr, addr, 16);
	// most specific first: exact proto+port, proto only, anything; for the program, then for any
	__u32 progs[2] = { program, 0 };
	for (int p = 0; p < 2; p++) {
		if (p == 1 && program == 0) break;
		k.program = progs[p];
		k.proto = proto; k.port = port;
		struct rule_val *v = bpf_map_lookup_elem(&rules, &k);
		if (v) return v;
		k.port = 0;
		v = bpf_map_lookup_elem(&rules, &k);
		if (v) return v;
		k.proto = 0;
		v = bpf_map_lookup_elem(&rules, &k);
		if (v) return v;
	}
	return NULL;
}

// read_exe reads an ancestor's executable identity into *ino and *dev: task -> mm -> exe_file,
// then the file's inode once, for its inode number and its superblock's device (the walk the
// egress program and the owners iterator read). Zeros for a task without an executable file
// (a kernel thread, a task between two executables). Returns nonzero for a failed read; the
// caller then ends the walk before the slot is counted.
static __always_inline int read_exe(struct task_struct *task, __u64 *ino, __u32 *dev)
{
	// Each pointer is written by its read and used only once that read succeeded: a failed
	// read leaves it untouched, and the return comes before any use.
	struct mm_struct *mm;
	struct file *exe;
	struct inode *inode;
	struct super_block *sb;
	long err;
	*ino = 0;
	*dev = 0;
	err = BPF_CORE_READ_INTO(&mm, task, mm);
	if (err)
		return 1;
	if (!mm)
		return 0;
	err = BPF_CORE_READ_INTO(&exe, mm, exe_file);
	if (err)
		return 1;
	if (!exe)
		return 0;
	// f_inode once, for both numbers: the walk runs on the connect path of every event
	err = BPF_CORE_READ_INTO(&inode, exe, f_inode);
	if (err)
		return 1;
	err = BPF_CORE_READ_INTO(ino, inode, i_ino);
	if (err)
		return 1;
	err = BPF_CORE_READ_INTO(&sb, inode, i_sb);
	if (err)
		return 1;
	err = BPF_CORE_READ_INTO(dev, sb, s_dev);
	return err != 0;
}

// fill_trace writes the trace onto a RESERVED event record: the ancestors of the connecting
// task's process, nearest first, from the task's group leader up real_parent, at most
// TRACE_DEPTH of them, each with its executable's identity. It informs the daemon only (6.5):
// decide() calls it once, after the verdict is fixed, it returns nothing, and nothing on the
// verdict path reads what it writes.
//
// Lock-free by design. Every read is a probe read (BPF_CORE_READ_INTO), which takes no lock
// and no reference, and a pointer read from kernel memory serves only as the address of the
// next probe read: it is never dereferenced. The walk is therefore racy (a task that execs or
// exits mid-walk gives the previous or the next executable, or zeros) but fault-safe: a failed
// read ends the walk with the slots filled so far, and a walk that cannot start leaves
// trace_len 0. The event is then delivered without a trace (6.6), with the verdict computed
// before. The chain ends at the idle task and at init, which are their own parents: the walk
// stops on pid 0 or 1 and on a parent that is the node itself, so it cannot turn around there.
//
// What the verifier is asked to accept, by reasoning only (this program has not been loaded
// with the trace: no root here, and the first load is the operator's root check of task 3.4):
//   - a loop with a constant bound, TRACE_DEPTH + 1 turns (bounded loops are in this file
//     already: lookup() and local_v6());
//   - probe reads whose source address is a pointer value read from kernel memory: the helper
//     takes any address, and the egress program's own exe identity already reads a chain that
//     way (exe -> f_inode -> i_sb -> s_dev);
//   - stores into the ring buffer record reserved before the call (the DNS tap memsets its
//     record the same way).
// Not ruled out here: the verifier may refuse the walk for a reason this reasoning misses, and
// the inlined frame of decide() must still fit the verifier's 512-byte stack. A refusal costs
// the load of the whole object, which costs the daemon its start: nothing is then attached,
// nothing is enforced and the heartbeat stays absent, which is allow.
static __always_inline void fill_trace(struct event *e, struct task_struct *t)
{
	// The reserve does not clear the record: it is memory as an earlier record left it, so
	// every byte the daemon may read is written here on every path, and the slots it must
	// not read are zero.
	__builtin_memset(e->trace, 0, sizeof(e->trace));
	__builtin_memset(e->pad, 0, sizeof(e->pad));
	e->trace_len = 0;
	e->trace_cut = 0;
	// written by its read, used only once that read succeeded (as in read_exe)
	struct task_struct *node;
	long err = BPF_CORE_READ_INTO(&node, t, group_leader);
	if (err)
		return;
	if (!node)
		return;
	// The last turn, i == TRACE_DEPTH, reads one ancestor more than the trace has slots for:
	// it only learns whether the chain goes on (6.3).
	for (int i = 0; i <= TRACE_DEPTH; i++) {
		struct task_struct *parent;
		__u32 pid;
		err = BPF_CORE_READ_INTO(&parent, node, real_parent);
		if (err)
			return;
		if (!parent)
			return;
		err = BPF_CORE_READ_INTO(&pid, parent, tgid);
		if (err)
			return;
		if (pid <= 1 || parent == node)
			return;
		if (i == TRACE_DEPTH) {
			e->trace_cut = 1;
			return;
		}
		__u64 ino = 0;
		__u32 dev = 0;
		if (read_exe(parent, &ino, &dev))
			return;
		e->trace[i].pid = pid;
		e->trace[i].exe_ino = ino;
		e->trace[i].exe_dev = dev;
		e->trace_len = (__u8)(i + 1);
		node = parent;
	}
}

static __always_inline int decide(struct socket *sock, struct sockaddr *address, __u8 hook)
{
	struct sockaddr_in6 sa = {};
	if (bpf_probe_read_kernel(&sa, sizeof(sa), address)) {
		bump(SS_ADDR_UNREADABLE);
		return 0;
	}
	__u8 addr[16] = {};
	__u16 dport;
	__u8 family;
	if (sa.sin6_family == AF_INET) {
		struct sockaddr_in *in = (struct sockaddr_in *)&sa;
		__builtin_memcpy(addr, &in->sin_addr, 4);
		dport = bpf_ntohs(in->sin_port);
		family = AF_INET;
	} else if (sa.sin6_family == AF_INET6) {
		__builtin_memcpy(addr, &sa.sin6_addr, 16);
		dport = bpf_ntohs(sa.sin6_port);
		family = AF_INET6;
		// v4-mapped ::ffff:a.b.c.d is a v4 destination
		__u8 m = 0;
		for (int i = 0; i < 10; i++) m |= addr[i];
		if (m == 0 && addr[10] == 0xff && addr[11] == 0xff) {
			__builtin_memcpy(addr, addr + 12, 4);
			__builtin_memset(addr + 4, 0, 12);
			family = AF_INET;
		}
	} else {
		return 0;  // unix, netlink ...: not ours
	}

	__u8 verdict;
	__u32 rule = 0;
	__u32 zero = 0;
	// The decision only reads the kill switch and the control state: const pointers to the
	// map values say so.
	const __u32 *k = bpf_map_lookup_elem(&kill, &zero);
	const struct control_state *c = bpf_map_lookup_elem(&control, &zero);
	__u64 now = bpf_ktime_get_ns();
	// the exe file as a trusted, acquired reference (kfunc): bpf_d_path needs a trusted
	// pointer, a walk through task->mm->exe_file is untrusted. Released at the end.
	struct task_struct *t = bpf_get_current_task_btf();
	struct file *exe = bpf_get_task_exe_file(t);
	struct exe_key ek = {};
	if (exe) {
		ek.ino = BPF_CORE_READ(exe, f_inode, i_ino);
		ek.dev = BPF_CORE_READ(exe, f_inode, i_sb, s_dev);
	} else {
		bump(SS_NO_EXE);
	}
	__u32 *pid_p = bpf_map_lookup_elem(&programs, &ek);
	__u32 program = pid_p ? *pid_p : 0;
	// sk_protocol is a 16-bit field holding an IPPROTO_* number below 256: the explicit cast is
	// the truncation to the 8-bit proto of rule_key and event that the assignment always did.
	__u8 proto = (__u8)BPF_CORE_READ(sock, sk, sk_protocol);

	bump(SS_DECISIONS);
	// Runtime contracts (contract.h): each violation is counted and resolves to an allow
	// verdict written here; none denies, none returns early (the event and the exe release
	// below are reached on every path).
	if (k && *k)
		verdict = V_ALLOW_KILL;
	else if (!CONTRACT(k != NULL, bump(SC_KILL_SLOT)))
		verdict = V_ALLOW_STALE;  // contract: kill slot readable; violated -> allow as stale
	else if (!CONTRACT(c != NULL, bump(SC_CONTROL_SLOT)))
		verdict = V_ALLOW_STALE;  // contract: control slot readable; violated -> allow as stale
	else if (c->heartbeat_ns == 0 || now - c->heartbeat_ns > HEARTBEAT_MAX_NS)
		verdict = V_ALLOW_STALE;
	else if (family == AF_INET ? local_v4(*(__u32 *)addr) : local_v6(addr))
		verdict = V_ALLOW_LOCAL;
	else {
		const struct rule_val *r = lookup(program, family, proto, dport, addr);
		if (r) rule = r->id;
		if (r && r->verdict == 1) verdict = V_ALLOW_RULE;
		else if (r && r->verdict == 2) verdict = V_DENY_RULE;
		// contract: a found rule's verdict is 1 or 2, so no rule is left at this point.
		// Violated -> allow in every mode, the rule id kept in the event.
		else if (!CONTRACT(r == NULL, bump(SC_RULE_VERDICT))) verdict = V_ALLOW_MONITOR;
		// contract: mode is monitor (0) or enforce (1). Violated -> treated as monitor.
		else if (!CONTRACT(c->mode == MODE_MONITOR || c->mode == MODE_ENFORCE, bump(SC_MODE)))
			verdict = V_ALLOW_MONITOR;
		else verdict = c->mode == MODE_ENFORCE ? V_DENY_DEFAULT : V_ALLOW_MONITOR;
	}

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (e) {
		e->pid = bpf_get_current_pid_tgid() >> 32;
		// tgid is a pid_t (int) and never negative: the cast keeps the bits, as before.
		e->ppid = (__u32)BPF_CORE_READ(t, real_parent, tgid);
		e->exe_ino = ek.ino;
		e->exe_dev = ek.dev;
		e->program = program;
		__builtin_memcpy(e->addr, addr, 16);
		e->dport = dport;
		e->family = family;
		e->proto = proto;
		e->verdict = verdict;
		e->hook = hook;
		bpf_get_current_comm(&e->comm, sizeof(e->comm));
		e->rule = rule;
		// the direct BTF walk from the trusted hook argument is a trusted pointer the cookie
		// helper accepts; a CO-RE read would hand it a scalar (the bpf_d_path lesson)
		struct sock *sk = sock->sk;
		e->cookie = sk ? bpf_get_socket_cookie(sk) : 0;
		e->path[0] = 0;
		// the path costs a d_path walk: only where the daemon needs it
		if (exe && (program == 0 || (c && (c->flags & FLAG_WANT_PATH))))
			if (bpf_d_path(&exe->f_path, e->path, sizeof(e->path)) < 0)
				e->path[0] = 0;
		// the trace informs only: read here, after the verdict, on the record that is reserved
		fill_trace(e, t);
		bpf_ringbuf_submit(e, 0);
	} else {
		bump(SS_EVENT_LOST);
	}
	if (exe)
		bpf_put_file(exe);
	return (verdict == V_DENY_RULE || verdict == V_DENY_DEFAULT) ? -EPERM : 0;
}

// BPF_PROG declares the ctx parameter of the inner function it generates, and these hooks read
// their arguments through the macro, never through ctx: -Wunused-parameter does not apply to it.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-parameter"
SEC("lsm/socket_connect")
int BPF_PROG(socket_connect, struct socket *sock, struct sockaddr *address,
	     int addrlen __attribute__((unused)) /* fixed by the hook signature, not needed */)
{
	return decide(sock, address, 0);
}

// Unconnected UDP (sendto with an address): the connect hook never sees it.
SEC("lsm/socket_sendmsg")
int BPF_PROG(socket_sendmsg, struct socket *sock, struct msghdr *msg,
	     int size __attribute__((unused)) /* fixed by the hook signature, not needed */)
{
	struct sockaddr *name = BPF_CORE_READ(msg, msg_name);
	if (!name)
		return 0;  // connected socket: decided at connect()
	return decide(sock, name, 1);
}
// End of the ctx region opened above socket_connect.
#pragma clang diagnostic pop

// Byte counting on egress, attached to the cgroup2 root. It only counts: every path returns 1
// (pass). The verdict belongs to the LSM hooks above; a failure to attach this program leaves
// them, the heartbeat and the events untouched (bytes are then unknown to the daemon).
SEC("cgroup_skb/egress")
int count_egress(struct __sk_buff *skb)
{
	__u64 c = bpf_get_socket_cookie(skb);
	if (!c)
		return 1;
	struct byte_count *v = bpf_map_lookup_elem(&bytes, &c);
	if (!v) {
		struct byte_count z = {};
		bpf_map_update_elem(&bytes, &c, &z, BPF_NOEXIST);
		v = bpf_map_lookup_elem(&bytes, &c);
		if (!v)
			return 1;
	}
	__sync_fetch_and_add(&v->bytes, skb->len);
	__sync_fetch_and_add(&v->pkts, 1);
	v->last_ns = bpf_ktime_get_ns();
	return 1;
}
