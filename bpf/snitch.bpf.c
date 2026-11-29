// snitchd: egress control at connect() time, in the kernel (BPF LSM).
//
// Fail-safe by construction, in this order:
//   kill switch  (pinned map "kill", flippable with bpftool from a serial console)  -> allow all
//   heartbeat    (the daemon writes a timestamp; stale for HEARTBEAT_MAX_NS)         -> allow all
//   local net    (RFC 1918, link-local, loopback; not a rule, cannot be deleted)      -> allow
//   rules        (program + destination prefix + proto/port -> allow/deny)
//   default      (monitor: allow and report; enforce: deny and report)
// Egress only: nothing here looks at accept() or inbound traffic.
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
CONTRACT_SIZE(struct event, 336);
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
const struct byte_count *unused_byte_count __attribute__((unused));
const struct rule_key *unused_rule_key __attribute__((unused));
const struct exe_key *unused_exe_key __attribute__((unused));
const struct control_state *unused_control __attribute__((unused));
const struct rule_val *unused_rule_val __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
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
