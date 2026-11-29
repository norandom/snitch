// owners.bpf.c: the socket-owner iterator (desktop-split 5.4), its own bpf2go object, Owners.
//
// What it does. A BPF iterator (section iter/task_file) over every task's open files: while a
// reader walks the iterator's seq file, the kernel calls the program once per (task, file),
// with ctx->task the owning task and ctx->file the open file. For a file that is a socket the
// program writes one struct owner to the seq file: the socket's cookie, the owner's process
// id (tgid, the number userspace sees) and the owner's executable identity, read from where
// the egress program reads it for events (task->mm->exe_file: f_inode->i_ino and
// f_inode->i_sb->s_dev), so the daemon can bind a cookie to a program by inode and device.
// Every other file writes nothing. A task without an executable file (a kernel thread) gives
// exe_ino = 0 and exe_dev = 0, the identity the egress program reports as program 0.
//
// Fail-safe implications. The object is read-only by construction: it declares no map and
// writes nothing to the kernel; its only output is the reader's seq file. The daemon loads and
// attaches it separately from the egress program, and it runs outside the verdict path:
// decide() reads nothing it emits, and a tracing program has no verdict to return. A load or
// attach failure can cost the names, never a connection: the daemon treats the object as an
// optional source (logged, the section unavailable), and bytes without an owner stay
// unidentified.
//
// The cookie is read from the socket, not through bpf_get_socket_cookie(). libbpf's
// bpf_helper_defs.h declares that helper for every program; which programs the verifier lets
// call it is decided at load, and in a tracing program it asks for a struct sock argument the
// verifier trusts. The trusted pointers here are ctx->task and ctx->file; a struct sock found
// under a file is a value read from kernel memory, which the verifier does not treat as
// trusted (the egress program passes its cookie read the hook's own argument for that reason,
// see the comment there). sk->sk_cookie is a kernel macro for __sk_common.skc_cookie, which
// vmlinux.h carries as a field, so a CO-RE read of it needs no helper privilege and is the
// way most likely to pass the verifier on the first root check. Its value is non-zero only for
// a socket whose cookie was already generated, which is every socket that passed an egress
// hook or sent a packet (both call the helper); a socket nobody counted reads 0 and binds
// nothing.
//
// Every read is a CO-RE read (bpf_probe_read_kernel): it takes no lock and holds no
// reference, and a failed read leaves that record's field zero, never ends the program and
// touches nothing. The walk task -> mm -> exe_file is therefore racy by design: a task that
// execs or exits during the walk gives the previous or the next executable, or zeros. The
// record informs the daemon; it decides nothing.
//
// Not verified on a kernel yet. Compiling under -Werror proves the source and the ABI test
// proves the object's BTF; the first load is the operator's root check (task 2.7). Its first
// run was rejected by the verifier (a reload of ctx->file after its null check, see
// owner_of_file); the second run is the proof of the fix.
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#include "contract.h"

// The inode type bits: a socket inode is S_IFSOCK, as fstat() reports for a socket descriptor.
#define S_IFMT 0170000
#define S_IFSOCK 0140000

// One record per socket file, 24 bytes. The daemon reads it from the iterator's seq file at
// these offsets, so the layout is pinned. No map shares this name (the object has no map).
struct owner {
	__u64 cookie;   // socket cookie: the key the egress program counts bytes under
	__u64 exe_ino;  // executable's inode number; 0 for a task without an executable file
	__u32 exe_dev;  // executable's superblock device, the dev of exe_key and event
	__u32 pid;      // owner's process id (tgid)
};

CONTRACT_SIZE(struct owner, 24);
CONTRACT_OFFSET(struct owner, cookie, 0);
CONTRACT_OFFSET(struct owner, exe_ino, 8);
CONTRACT_OFFSET(struct owner, exe_dev, 16);
CONTRACT_OFFSET(struct owner, pid, 20);

// bpf2go mirrors struct owner in Go (-type owner in internal/bpf/gen.go); this keeps the type
// in the object's BTF.
const struct owner *unused_owner __attribute__((unused));

char LICENSE[] SEC("license") = "GPL";

// socket_of returns the socket an open file holds, or NULL for any other file. The inode's
// type is the one test that is ABI. The kernel's own tests are not available to BPF: its
// FMODE_SOCKET flag no longer exists in 7.x kernels, and sock_from_file() compares f_op with
// a static table BPF cannot name. private_data is a void *: the kernel sets it to the socket
// together with socket->file for this very file (sock_alloc_file), so both are checked before
// the pointer is used as a socket.
static __always_inline struct socket *socket_of(struct file *f)
{
	umode_t mode = 0;
	BPF_CORE_READ_INTO(&mode, f, f_inode, i_mode);
	if ((mode & S_IFMT) != S_IFSOCK)
		return NULL;
	struct socket *sock = NULL;
	BPF_CORE_READ_INTO(&sock, f, private_data);
	if (!sock)
		return NULL;
	struct file *back = NULL;
	BPF_CORE_READ_INTO(&back, sock, file);
	return back == f ? sock : NULL;
}

// exe_identity fills the executable identity from task->mm->exe_file, the file the egress
// program names on its events by f_inode->i_ino and f_inode->i_sb->s_dev. A kernel thread has
// no mm, and a task between execs may have no exe_file: the fields then stay zero.
static __always_inline void exe_identity(struct task_struct *task, struct owner *o)
{
	struct mm_struct *mm = NULL;
	BPF_CORE_READ_INTO(&mm, task, mm);
	if (!mm)
		return;
	struct file *exe = NULL;
	BPF_CORE_READ_INTO(&exe, mm, exe_file);
	if (!exe)
		return;
	BPF_CORE_READ_INTO(&o->exe_ino, exe, f_inode, i_ino);
	BPF_CORE_READ_INTO(&o->exe_dev, exe, f_inode, i_sb, s_dev);
}

SEC("iter/task_file")
int owner_of_file(struct bpf_iter__task_file *ctx)
{
	// The kernel calls this for every open file of every task; only a socket file emits.
	// In this context ctx->task and ctx->file are pointers the verifier sees as possibly
	// NULL (PTR_TO_BTF_ID_OR_NULL), and only the register a null check tested is refined.
	// Each field is therefore read from the context once, checked, and used only through its
	// local: the empty asm hides each local from the optimizer after its check (the kernel's
	// OPTIMIZER_HIDE_VAR idiom), so clang cannot rematerialise a second, unchecked load of
	// the field (the first root check, 2.7, was rejected for exactly that reload:
	// "R3 pointer arithmetic on ptr_or_null_ prohibited, null-check it first").
	struct task_struct *task = ctx->task;
	struct file *file = ctx->file;
	if (!task || !file)
		return 0;
	asm volatile("" : "+r"(task));
	asm volatile("" : "+r"(file));
	struct socket *sock = socket_of(file);
	if (!sock)
		return 0;
	struct owner o = {};
	struct sock *sk = NULL;
	BPF_CORE_READ_INTO(&sk, sock, sk);
	// sk_cookie is a macro in the kernel; vmlinux.h has the field it names. The cookie is an
	// atomic64_t there (its counter is the value): eight bytes, read as they are.
	if (sk)
		BPF_CORE_READ_INTO(&o.cookie, sk, __sk_common.skc_cookie.counter);
	// tgid is a pid_t that is never negative: its four bytes are the process id as they are.
	BPF_CORE_READ_INTO(&o.pid, task, tgid);
	exe_identity(task, &o);
	// A write the seq file cannot take (it overflowed) is handled by the kernel, which retries
	// this same (task, file) with a bigger buffer. The program returns 0 either way: an
	// iterator's return value carries nothing.
	bpf_seq_write(ctx->meta->seq, &o, sizeof(o));
	return 0;
}
