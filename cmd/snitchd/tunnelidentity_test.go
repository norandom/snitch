package main

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/norandom/snitch/internal/rules"
	"github.com/norandom/snitch/internal/tunnel"
)

// tunnelidentity_test.go: a scan's identities over one mount table read (scanIdentities). A scan
// reads the table once however many paths it checks, classifies as the identity that reads the
// table per path does, reads it anew for every scan, and answers doubt when it cannot read it.

// identityHost is a host in a directory: files, a symlinked directory, and a proc root whose
// <pid>/exe links point at the files, so ProcIdentity reads it as it reads /proc.
type identityHost struct {
	dir, proc string
	procs     []tunnel.Process
}

// forgedPid's exe path reads vpn-b, a listed path, while the file it runs is other: what a bind
// mount over vpn-b in a private mount namespace shows. Its identity is read through forgedLink.
const forgedPid, forgedLink = 101, 9101

func newIdentityHost(t *testing.T) *identityHost {
	t.Helper()
	h := &identityHost{dir: t.TempDir(), proc: t.TempDir()}
	if err := os.Mkdir(filepath.Join(h.dir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"vpn-a", "vpn-b", "other", "openvpn", "holder", "curl"} {
		if err := os.WriteFile(h.bin(f), []byte("#!"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(h.dir, "bin"), filepath.Join(h.dir, "link")); err != nil {
		t.Fatal(err)
	}
	h.run(t, 100, "vpn-a", nil)
	h.link(t, forgedLink, "other")
	h.procs = append(h.procs, tunnel.Process{Pid: forgedPid, Path: h.bin("vpn-b")})
	h.run(t, 102, "openvpn", nil)
	h.run(t, 103, "holder", []string{"tun7"})
	h.run(t, 104, "curl", nil)
	return h
}

func (h *identityHost) bin(name string) string { return filepath.Join(h.dir, "bin", name) }

// link makes the proc root's <pid>/exe a link to the file name.
func (h *identityHost) link(t *testing.T, pid uint32, name string) {
	t.Helper()
	dir := filepath.Join(h.proc, strconv.Itoa(int(pid)))
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(h.bin(name), filepath.Join(dir, "exe")); err != nil {
		t.Fatal(err)
	}
}

// run adds a process running the file name, with the tun devices tun.
func (h *identityHost) run(t *testing.T, pid uint32, name string, tun []string) {
	t.Helper()
	h.link(t, pid, name)
	h.procs = append(h.procs, tunnel.Process{Pid: pid, Path: h.bin(name), Tun: tun})
}

// identities is ProcIdentity over the proc root, with the forged process's identity read
// through its link to the file it runs.
func (h *identityHost) identities(exe func(string) (tunnel.Exe, error)) func(tunnel.Process) (tunnel.Exe, error) {
	read := tunnel.ProcIdentity(h.proc, exe)
	return func(p tunnel.Process) (tunnel.Exe, error) {
		if p.Pid == forgedPid {
			return read(tunnel.Process{Pid: forgedLink, Path: h.bin("other")})
		}
		return read(p)
	}
}

// list names two files by path (one tcp), one through the symlink, one absent, and openvpn.
func (h *identityHost) list() tunnel.List {
	return tunnel.ParseList([]byte(strings.Join([]string{h.bin("vpn-a"), h.bin("vpn-b") + " tcp",
		filepath.Join(h.dir, "link", "vpn-a"), h.bin("absent"), "openvpn"}, "\n")))
}

func (h *identityHost) table() ([]tunnel.Process, error) { return h.procs, nil }

// plainSources are the sources as the daemon built them before scanIdentities: the rules
// package's identity, which reads the mount table for every path.
func (h *identityHost) plainSources() tunnel.Sources {
	identity := rules.OSFS(func(string) {}).Identity
	exe := func(p string) (tunnel.Exe, error) { k, err := identity(p); return tunnel.Exe(k), err }
	return tunnel.Sources{Table: h.table, Identity: h.identities(exe), Resolve: tunnel.ResolvePlain(exe)}
}

// scanSources are the daemon's sources of one scan, with the forged process's identity read as
// identities reads it.
func (h *identityHost) scanSources(t *testing.T, open func() (io.ReadCloser, error)) tunnel.Sources {
	src, done := scanIdentities(h.proc, func(string) {}, open)(tunnel.Sources{Table: h.table})
	t.Cleanup(done)
	read := src.Identity
	src.Identity = func(p tunnel.Process) (tunnel.Exe, error) {
		if p.Pid == forgedPid {
			p = tunnel.Process{Pid: forgedLink, Path: h.bin("other")}
		}
		return read(p)
	}
	return src
}

func countOpens(n *int) func() (io.ReadCloser, error) {
	return func() (io.ReadCloser, error) { *n++; return rules.OpenMountinfo() }
}

// TestScanReadsTheMountTableOnce: a scan of 1, 16 or 256 path entries, and processes the list
// names, reads the mount table once.
func TestScanReadsTheMountTableOnce(t *testing.T) {
	for _, n := range []int{1, 16, 256} {
		h := newIdentityHost(t)
		var lines []string
		for i := range n - 1 {
			lines = append(lines, h.bin(fmt.Sprintf("f%d", i)))
			if err := os.WriteFile(lines[i], nil, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		lines = append(lines, h.bin("vpn-a"))
		opens := 0
		s := tunnel.Scan(h.scanSources(t, countOpens(&opens)), tunnel.ParseList([]byte(strings.Join(lines, "\n"))))
		if f := s.Facts(); opens != 1 || len(f.Carriers) != 2 || len(f.Problems) != 0 {
			t.Errorf("%d path entries: %d reads of the mount table, facts %+v; want 1 read, vpn-a and the tun holder", n, opens, f)
		}
	}
}

// TestEveryScanReadsTheTableAnew: each scan of one side opens the table for itself and finds what
// the first found.
func TestEveryScanReadsTheTableAnew(t *testing.T) {
	h := newIdentityHost(t)
	opens := 0
	perScan := scanIdentities(h.proc, func(string) {}, countOpens(&opens))
	var facts []tunnel.Facts
	for range 2 {
		src, done := perScan(tunnel.Sources{Table: h.table})
		facts = append(facts, tunnel.Scan(src, h.list()).Facts())
		done()
	}
	if opens != 2 || !reflect.DeepEqual(facts[0], facts[1]) || len(facts[0].Carriers) == 0 {
		t.Errorf("two scans: %d opens, facts %+v then %+v; want a read each and the same carriers", opens, facts[0], facts[1])
	}
}

// flows are a flow of every process of the host, by UDP and TCP to a peer and by UDP to DNS.
func (h *identityHost) flows(t *testing.T) []tunnel.Flow {
	t.Helper()
	identity := rules.OSFS(func(string) {}).Identity
	read := h.identities(func(p string) (tunnel.Exe, error) { k, err := identity(p); return tunnel.Exe(k), err })
	var out []tunnel.Flow
	for _, p := range h.procs {
		k, err := read(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range []struct {
			proto uint8
			port  uint16
		}{{syscall.IPPROTO_UDP, 41641}, {syscall.IPPROTO_TCP, 443}, {syscall.IPPROTO_UDP, 53}} {
			out = append(out, tunnel.Flow{Exe: k, Pid: p.Pid, Addr: netip.MustParseAddr("203.0.113.9"), Proto: f.proto, Port: f.port})
		}
	}
	return out
}

func classes(s *tunnel.State, flows []tunnel.Flow) []tunnel.Class {
	out := make([]tunnel.Class, 0, len(flows))
	for _, f := range flows {
		out = append(out, s.Classify(f))
	}
	return out
}

// TestScanIdentitiesClassifyAsBefore: the same processes and list give the same facts and the
// same classes with one table read per scan as with a read per path.
func TestScanIdentitiesClassifyAsBefore(t *testing.T) {
	h := newIdentityHost(t)
	before := tunnel.Scan(h.plainSources(), h.list())
	opens := 0
	after := tunnel.Scan(h.scanSources(t, countOpens(&opens)), h.list())
	if !reflect.DeepEqual(after.Facts(), before.Facts()) {
		t.Errorf("facts\n%+v\nwith a read per path\n%+v", after.Facts(), before.Facts())
	}
	flows := h.flows(t)
	if got, want := classes(after, flows), classes(before, flows); !reflect.DeepEqual(got, want) {
		t.Errorf("classes %q, with a read per path %q", got, want)
	}
	// As root the fixture's openvpn is sealed and listed; the comparison above still holds.
	if bf := before.Facts(); os.Geteuid() != 0 && (len(bf.Carriers) != 2 || len(bf.Problems) != 3 || opens != 1) {
		t.Errorf("the fixture lost its point: facts %+v after %d reads; want vpn-a and the holder, 3 problems, 1 read", bf, opens)
	}
}

// TestScanWithoutAMountTableIsOrdinary: a table that cannot be read whole leaves no carrier and
// makes every path entry the problem of an unresolved path; every flow is ordinary.
func TestScanWithoutAMountTableIsOrdinary(t *testing.T) {
	h := newIdentityHost(t)
	none := func(string) (tunnel.Exe, error) { return tunnel.Exe{}, errors.New("no identity") }
	unresolved := tunnel.Scan(tunnel.Sources{Table: h.table, Identity: h.identities(none), Resolve: tunnel.ResolvePlain(none)}, h.list())
	for what, open := range map[string]func() (io.ReadCloser, error){
		"open fails": func() (io.ReadCloser, error) { return nil, errors.New("open failed") },
		"read fails": func() (io.ReadCloser, error) { return io.NopCloser(&failingReader{}), nil },
	} {
		s := tunnel.Scan(h.scanSources(t, open), h.list())
		if !reflect.DeepEqual(s.Facts(), unresolved.Facts()) {
			t.Errorf("%s: facts\n%+v\nwant those of unresolved paths\n%+v", what, s.Facts(), unresolved.Facts())
		}
		for i, c := range classes(s, h.flows(t)) {
			if c != tunnel.Ordinary {
				t.Errorf("%s: flow %d is %q", what, i, c)
			}
		}
	}
}

// failingReader gives one row of a table and then fails.
type failingReader struct{ done bool }

func (r *failingReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, errors.New("read failed")
	}
	r.done = true
	return copy(p, "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n"), nil
}

// TestEveryScanMakesItsOwnSources: the side asks perScan once per scan, scans with what it made
// and ends it after the scan, so no scan uses another's table.
func TestEveryScanMakesItsOwnSources(t *testing.T) {
	rig := newTunnelRig(t)
	made, ended := 0, 0
	rig.side.perScan = func(src tunnel.Sources) (tunnel.Sources, func()) {
		made++
		ino := uint64(made)
		src.Identity = func(tunnel.Process) (tunnel.Exe, error) {
			if ended == made {
				return tunnel.Exe{}, errors.New("used after the end of its scan")
			}
			return tunnel.Exe{Ino: ino}, nil
		}
		return src, func() { ended++ }
	}
	for scan := 1; scan <= 2; scan++ {
		rig.side.runScan(scan == 1)
		f := rig.side.newest.Load().state.Facts()
		if made != scan || ended != scan || len(f.Carriers) != 1 || rig.side.newest.Load().state.Classify(tunnel.Flow{Exe: tunnel.Exe{Ino: uint64(scan)},
			Pid: tsPid, Addr: netip.MustParseAddr("203.0.113.9"), Proto: syscall.IPPROTO_UDP, Port: 41641}) != tunnel.Transport {
			t.Errorf("scan %d: perScan made %d sources and ended %d, facts %+v; want the scan's own identity, ended", scan, made, ended, f)
		}
	}
}
