// resolve.go: ProcIdentity and ResolvePlain, the real Identity and Resolve of Sources. ProcIdentity
// is the key of a process's executable; ResolvePlain is what the daemon's mount namespace shows
// at a listed process's exe path. The path is opened with openat2 and RESOLVE_NO_SYMLINKS, so a
// symlink in any component refuses it, and the identity and the attributes are read from that
// one opened file, so the file judged is the file opened. A process's exe link names the
// file's path in the process's own mount namespace without symlinks (the kernel prints the
// path the executable was reached by, resolved); a symlink on that path in the daemon's
// namespace means the two namespaces differ there, which is how a user makes a path of their
// choosing resolve to a file of their choosing (a symlink in the host, covered by a mount in a
// namespace of their own).
//
// Fail-safe implications: none on kernel egress. ProcIdentity resolves one path through the
// identity it is given and reads one link; ResolvePlain opens one path with O_PATH (no read, no
// write, no open of the file's contents) and closes it before it returns. Any failure is an error, and Scan then does not take the process as a carrier by
// the evidence that needed it.
package tunnel

import (
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/norandom/snitch/internal/contract"
)

// ResolvePlain resolves path without following a symlink in any component; identity resolves
// the opened file through /proc/self/fd (the daemon passes the rules package's resolver, which
// follows that one magic link to the opened file). The result is Sealed when the file is a
// regular file owned by root, writable by neither group nor others, with one link, on a mount
// without nosuid; the attributes and the mount's flags come from the opened descriptor.
func ResolvePlain(identity func(path string) (Exe, error)) func(string) (Resolved, error) {
	contract.Require(identity != nil, "tunnel.ResolvePlain: no identity")
	return func(path string) (Resolved, error) {
		how := &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS}
		fd, err := unix.Openat2(unix.AT_FDCWD, path, how)
		if err != nil {
			return Resolved{}, err
		}
		defer func() { _ = unix.Close(fd) }()
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return Resolved{}, err
		}
		var sfs unix.Statfs_t
		if err := unix.Fstatfs(fd, &sfs); err != nil {
			return Resolved{}, err
		}
		exe, err := identity("/proc/self/fd/" + strconv.Itoa(fd))
		if err != nil {
			return Resolved{}, err
		}
		return Resolved{Exe: exe, Sealed: sealed(st, sfs.Flags)}, nil
	}
}

// sealed is a regular file owned by root, writable by neither group nor others, with one link,
// on a mount whose flags (statfs f_flags) lack nosuid. On a filesystem the kernel trusts, a user
// without root's privileges cannot give a file to root, a copy belongs to the copier and a hard
// link makes two links. A filesystem image shows whatever owner, links and mode it was made
// with, so a mount a user can make is excluded by its nosuid flag: udisks (a loop image) and
// fusermount mount with nosuid (their documented behaviour, not tested here). Not covered: a
// mount root made without nosuid, whose files are taken as they show.
func sealed(st unix.Stat_t, mountFlags int64) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Uid == 0 && st.Mode&0o022 == 0 && st.Nlink == 1 &&
		mountFlags&unix.ST_NOSUID == 0
}

// ProcIdentity is the real identity delegate over the same root: identity resolves the path
// root/<pid>/exe (the daemon passes the rules package's resolver; for a process in the daemon's
// mount namespace the key is then the one the kernel puts on events, for another the resolver
// can fall back to stat's device and the key can differ, which leaves the process ordinary),
// and the exe link is read again afterwards; a link that changed or went away is errChanged,
// so an exec during the scan cannot lend its identity to the old path.
func ProcIdentity(root string, identity func(path string) (Exe, error)) func(Process) (Exe, error) {
	contract.Require(root != "" && identity != nil, "tunnel.ProcIdentity: incomplete arguments")
	return func(p Process) (Exe, error) {
		link := filepath.Join(root, strconv.FormatUint(uint64(p.Pid), 10), "exe")
		exe, err := identity(link)
		if err != nil {
			return Exe{}, err
		}
		if now, err := os.Readlink(link); err != nil || now != p.Path {
			return Exe{}, errChanged
		}
		return exe, nil
	}
}
