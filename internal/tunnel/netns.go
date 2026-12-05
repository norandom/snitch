// netns.go: OpenHolder, the real Holder of ProcReader, and its namespace check of a tun
// descriptor. A tun descriptor's fdinfo names an interface, but any user can make that name: a
// process in a user and network namespace of its own may create a tun of any name there and
// pass the descriptor to a process that stays in the host namespace. So a descriptor is
// evidence only when the device it is attached to lives in the daemon's own network namespace,
// which the kernel tells through the TUNGETDEVNETNS ioctl on the descriptor (it answers with the
// device's namespace, dev_net(tun->dev), drivers/net/tun.c v6.12). The holder's own namespace
// (/proc/<pid>/ns/net) says nothing about the device, as the passing above shows.
//
// What the check does not stop, read from the same source and not tested: creating a device in
// the daemon's namespace needs CAP_NET_ADMIN there, but attaching to an existing one does not
// when the device has neither an owner nor a group set (tun_not_capable) and a queue is free: a
// persistent device nobody holds, or a multiqueue device. A user who attaches so is a carrier
// for the pids that hold it.
//
// The holder opens a pidfd of the process, and each check takes a duplicate of one descriptor
// with pidfd_getfd, which needs ptrace access to the process (root, or CAP_SYS_PTRACE; Yama's
// ptrace_scope 3 refuses it even to root); the ioctl needs an attached descriptor and
// CAP_NET_ADMIN in the user namespace that owns the device's network namespace. Without them the
// check fails and no descriptor is evidence: an unprivileged daemon in the host's namespaces
// recognises no tun holder at all. A carrier whose device lives in another network namespace (a
// container's own VPN) is not recognised either.
//
// The duplicate is a second reference to the holder's open file, not a new open: it adds no
// queue to a multiqueue device (a queue belongs to an open of /dev/net/tun) and does not change
// persistence (only the TUNSETPERSIST ioctl does). It is never read or written; the only
// operations on it are fstat, the ioctl and close, and it is closed right after the ioctl. What
// it can disturb, read from tun.c v6.12 and not tested: if the holder closes its last
// descriptor while the duplicate is open, the file's release (tun_chr_close: detaching the queue
// and, for a device that is not persistent, removing the interface) runs at the duplicate's
// close instead; until then the old queue is still attached, so a holder that re-creates a
// single-queue device of the same name in that window (OpenVPN restarting with `dev tun0`) gets
// EBUSY from TUNSETIFF (tun_attach: one queue attached and no IFF_MULTI_QUEUE). The window is
// the duplicate's lifetime: pidfd_getfd, fstat, the ioctl, close.
//
// Fail-safe implications: none on kernel egress; the check changes no state of the holder or
// of the device beyond that delayed release. Every failure answers false, which makes the
// descriptor no evidence, and every descriptor a check obtains is closed before it returns.
package tunnel

import (
	"golang.org/x/sys/unix"
)

// tunMajor and tunMinor are the tun driver's character device, 10:200 (TUN_MINOR in the
// kernel's miscdevice.h).
const (
	tunMajor = 10
	tunMinor = 200
)

// OpenHolder opens a pidfd of process pid, so the holder's checks reach that process or, once it
// is gone, nothing. When the pidfd cannot be opened every check answers false.
func OpenHolder(pid uint32) Holder {
	pidfd, err := unix.PidfdOpen(int(pid), 0)
	if err != nil {
		return Holder{SameNet: func(int) bool { return false }, Close: func() {}}
	}
	return Holder{SameNet: func(fd int) bool { return sameNetns(pidfd, fd) }, Close: func() { _ = unix.Close(pidfd) }}
}

// sameNetns reports whether descriptor fd of the process behind pidfd is a tun device in the
// caller's network namespace. A process gone, a descriptor that is no longer the tun device, a
// refused system call or a kernel without these calls all answer false.
func sameNetns(pidfd, fd int) bool {
	var own unix.Stat_t
	if unix.Stat("/proc/self/ns/net", &own) != nil {
		return false
	}
	ns, ok := deviceNetns(pidfd, fd)
	if !ok {
		return false
	}
	defer func() { _ = unix.Close(ns) }()
	var st unix.Stat_t
	if unix.Fstat(ns, &st) != nil {
		return false
	}
	return st.Dev == own.Dev && st.Ino == own.Ino
}

// deviceNetns takes a duplicate of the process's descriptor fd, asks the tun driver for the
// namespace of its device and closes the duplicate before it returns; the caller closes the
// namespace descriptor it returns.
func deviceNetns(pidfd, fd int) (int, bool) {
	dup, err := unix.PidfdGetfd(pidfd, fd, 0)
	if err != nil {
		return -1, false
	}
	defer func() { _ = unix.Close(dup) }()
	// Removing this guard changes no answer for the files tested (a pipe, /dev/null: the ioctl
	// fails on them too); it keeps the 'T' ioctl from reaching any driver but tun's.
	if !isTun(dup) {
		return -1, false
	}
	ns, err := unix.IoctlRetInt(dup, unix.TUNGETDEVNETNS)
	if err != nil {
		return -1, false
	}
	return ns, true
}

// isTun reports whether fd is the tun character device, so the ioctl reaches the tun driver and
// not whatever file the holder put under that number since the scan read its link
// (TUNGETDEVNETNS's number is in the terminal ioctls' 'T' range).
func isTun(fd int) bool {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return false
	}
	return st.Mode&unix.S_IFMT == unix.S_IFCHR && st.Rdev == unix.Mkdev(tunMajor, tunMinor)
}
