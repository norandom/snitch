// proc.go: the real process-table reader behind Sources (task 5.1). A descriptor of a process
// is evidence of a tun device when three things hold: its link reads /dev/net/tun, its fdinfo
// names the interface it is attached to (the tun driver prints "iff:\t<name>" there, with an
// empty name for a descriptor not attached to any interface; captured on Linux 7.3 from
// tailscaled, openvpn and a bare open of /dev/net/tun, see fixtures_test.go), and the holder's
// SameNet check (netns.go) finds the device in the daemon's own network namespace. The last one
// stops a forgery any user can make: a tun created in a user and network namespace of one's own
// carries any name and can be passed to a process in the host namespace. The holder is opened
// before the process's descriptors are read, so its checks reach the process whose descriptors
// were read. The link is read first because a readlink is one system call where fdinfo needs an
// open, a read and a close, and only tun links lead to the fdinfo read and the check.
//
// Fail-safe implications: none on kernel egress; it reads /proc and writes nothing. Each read
// is bounded (processes, descriptors per process, bytes of fdinfo, namespace checks per read)
// and the read stops at a deadline checked before each /proc entry; one system call that
// blocks is not bounded by it. A process, descriptor or fdinfo that cannot be read or does not
// parse, and a check that fails or is past its bound, contributes no tun device, so its program
// is not a carrier by this evidence. A read that stops at the deadline or a bound returns what
// it found with ErrPartial: every tun device in it passed the whole check, so a partial read
// makes nothing a carrier that a whole one would not.
package tunnel

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/norandom/snitch/internal/clean"
	"github.com/norandom/snitch/internal/contract"
)

const (
	tunPath    = "/dev/net/tun"  // the tun driver's character device, as a descriptor's link reads
	maxEntries = 1 << 16         // directory entries of the /proc root read per scan
	maxFds     = 4096            // descriptors looked at per process
	maxTun     = 64              // distinct interfaces kept per process
	maxChecks  = 64              // SameNet checks per read
	maxFdinfo  = 4096            // bytes of one fdinfo file; a tun descriptor's is under 100
	ifNameSize = 16              // the kernel's IFNAMSIZ: a name is at most 15 bytes
	maxPath    = 4096            // the kernel's PATH_MAX
	budget     = 2 * time.Second // the deadline of one read, from its start; the design scans every 10 s
)

// ErrPartial is a table read that stopped early; it comes with the processes read until then.
var ErrPartial = errors.New("read in part")

// errChanged is a process whose executable changed between the table read and its identity.
var errChanged = errors.New("the process changed its executable during the scan")

// Holder checks the tun descriptors of one process: SameNet(fd) reports whether descriptor fd is
// a tun device in the daemon's network namespace; Close releases the holder.
type Holder struct {
	SameNet func(fd int) bool
	Close   func()
}

// ProcReader configures the real table reader.
type ProcReader struct {
	Root string                  // the proc root, "/proc" in the daemon
	Open func(pid uint32) Holder // the holder of a process, OpenHolder in the daemon
	Now  func() time.Time        // the clock of the deadline, time.Now in the daemon
}

// tableRead is the state of one table read: its deadline, the checks it has spent and why it
// stopped early ("" while it has not).
type tableRead struct {
	ProcReader
	deadline time.Time
	checks   int
	cut      string
}

// ProcTable is the real table reader. A process whose exe link cannot be read (a kernel thread,
// a process gone, or one the reader may not inspect) is left out. A read that stops at its
// deadline or a bound returns the processes read so far with an error wrapping ErrPartial.
func ProcTable(r ProcReader) func() ([]Process, error) {
	contract.Require(r.Root != "" && r.Open != nil && r.Now != nil, "tunnel.ProcTable: incomplete reader")
	return func() ([]Process, error) {
		names, err := dirNames(r.Root, maxEntries+1)
		if err != nil {
			return nil, err
		}
		t := &tableRead{ProcReader: r, deadline: r.Now().Add(budget)}
		if len(names) > maxEntries {
			names, t.cut = names[:maxEntries], fmt.Sprintf("more than %d entries in %s", maxEntries, r.Root)
		}
		out := t.readAll(names)
		if t.cut != "" {
			return out, fmt.Errorf("%w: %s", ErrPartial, t.cut)
		}
		return out, nil
	}
}

// readAll reads the processes among names until the deadline.
func (t *tableRead) readAll(names []string) []Process {
	var out []Process
	for _, name := range names {
		if t.Now().After(t.deadline) {
			t.stop(fmt.Sprintf("stopped at its deadline of %v", budget))
			return out
		}
		if pid, ok := pidOf(name); ok {
			if p, ok := t.readProcess(name, pid); ok {
				out = append(out, p)
			}
		}
	}
	return out
}

// pidOf parses a /proc entry name as a pid: canonical decimal, not zero.
func pidOf(name string) (uint32, bool) {
	n, err := strconv.ParseUint(name, 10, 32)
	if err != nil || n == 0 || !decimal(name) {
		return 0, false
	}
	return uint32(n), true
}

// decimal reports whether a name is a canonical decimal number of 32 bits, as the kernel names
// /proc entries and descriptors: no sign, no leading zero.
func decimal(name string) bool {
	n, err := strconv.ParseUint(name, 10, 32)
	return err == nil && strconv.FormatUint(n, 10) == name
}

// readProcess reads one process: its executable's path and the tun interfaces it holds. Its
// holder is opened first and closed before it returns.
func (t *tableRead) readProcess(name string, pid uint32) (Process, bool) {
	h := t.Open(pid)
	defer h.Close()
	dir := filepath.Join(t.Root, name)
	path, err := os.Readlink(filepath.Join(dir, "exe"))
	if err != nil {
		return Process{}, false
	}
	return Process{Pid: pid, Path: path, Tun: t.tunInterfaces(dir, h)}, true
}

// tunInterfaces lists the interfaces of the tun descriptors in dir/fd that pass the namespace
// check, at most maxTun. An interface already found is not checked again on a further
// descriptor (a multiqueue device has one per queue).
func (t *tableRead) tunInterfaces(dir string, h Holder) []string {
	fds, err := dirNames(filepath.Join(dir, "fd"), maxFds+1)
	if err != nil {
		return nil
	}
	if len(fds) > maxFds {
		fds = fds[:maxFds]
		t.stop(fmt.Sprintf("a process with more than %d descriptors", maxFds))
	}
	var out []string
	for _, fd := range fds {
		name, ok := interfaceAt(dir, fd)
		if !ok || len(out) >= maxTun || slices.Contains(out, name) || !t.check(h, fd) {
			continue
		}
		out = append(out, name)
	}
	return out
}

// interfaceAt reads the interface of descriptor fd in dir when its link is the tun device.
func interfaceAt(dir, fd string) (string, bool) {
	if !decimal(fd) {
		return "", false
	}
	if l, err := os.Readlink(filepath.Join(dir, "fd", fd)); err != nil || l != tunPath {
		return "", false
	}
	b, err := readBounded(filepath.Join(dir, "fdinfo", fd), maxFdinfo)
	if err != nil {
		return "", false
	}
	return interfaceOf(b)
}

// check spends one of the read's namespace checks; past maxChecks a descriptor is no evidence
// and the read is partial.
func (t *tableRead) check(h Holder, fd string) bool {
	if t.checks >= maxChecks {
		t.stop(fmt.Sprintf("more than %d tun descriptors to check", maxChecks))
		return false
	}
	t.checks++
	n, _ := strconv.Atoi(fd)
	return h.SameNet(n)
}

// stop records the first reason the read is partial.
func (t *tableRead) stop(why string) {
	if t.cut == "" {
		t.cut = why
	}
}

// interfaceOf reads the interface name from a tun descriptor's fdinfo: exactly one line
// "iff:\t<name>" with a valid name. No such line, an empty name (not attached), a second iff
// line or an invalid name is no interface.
func interfaceOf(b []byte) (string, bool) {
	name, found := "", false
	for _, line := range strings.Split(string(b), "\n") {
		v, ok := strings.CutPrefix(line, "iff:")
		if !ok {
			continue
		}
		if found {
			return "", false
		}
		name, found = strings.TrimPrefix(v, "\t"), true
	}
	if !found || !validIfName(name) {
		return "", false
	}
	return name, true
}

// validIfName is the kernel's dev_valid_name (1 to 15 bytes, not "." or "..", no '/', ':' or
// white space) plus text clean leaves unchanged (valid UTF-8, no control or formatting rune).
func validIfName(s string) bool {
	if len(s) == 0 || len(s) >= ifNameSize || s == "." || s == ".." || !safe(s) {
		return false
	}
	return !strings.ContainsAny(s, "/: \t\n\v\f\r")
}

// validInterfaces keeps the valid names of a process's tun interfaces, at most maxTun.
func validInterfaces(names []string) []string {
	var out []string
	for _, n := range names {
		if validIfName(n) && len(out) < maxTun && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// validPath is an absolute, clean path of at most PATH_MAX bytes that clean leaves unchanged.
// The kernel's " (deleted)" suffix of a replaced executable passes.
func validPath(p string) bool {
	return len(p) > 1 && len(p) <= maxPath && p[0] == '/' && filepath.Clean(p) == p && safe(p)
}

// safe reports whether clean.Text leaves s unchanged: the project's one definition of text
// that may be shown.
func safe(s string) bool { return string(clean.Text(s)) == s }

// dirNames reads at most n entry names of a directory, in the directory's order.
func dirNames(dir string, n int) ([]string, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	names, err := f.Readdirnames(n)
	if errors.Is(err, io.EOF) {
		return nil, nil
	}
	return names, err
}

// readBounded reads a file of at most max bytes; a longer file is an error.
func readBounded(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, errors.New(path + ": longer than " + strconv.Itoa(max) + " bytes")
	}
	return b, nil
}
