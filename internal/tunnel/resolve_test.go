package tunnel

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// statIdentity is a test resolver: the inode of the file at path, symlinks followed, as the
// rules package's resolver follows the /proc/self/fd link.
func statIdentity(path string) (Exe, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return Exe{}, err
	}
	return Exe{Ino: st.Ino, Dev: uint32(st.Dev)}, nil
}

// TestResolvePlainRefusesSymlinks: a symlink as the last component or as a directory on the way
// refuses the path; a plain path resolves to its file, not sealed when a user owns it.
func TestResolvePlainRefusesSymlinks(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "bin", "python3")
	must(t, os.MkdirAll(filepath.Dir(file), 0o755))
	must(t, os.WriteFile(file, []byte("#!"), 0o755))
	must(t, os.Symlink(file, filepath.Join(dir, "openvpn")))
	must(t, os.Symlink(filepath.Join(dir, "bin"), filepath.Join(dir, "sbin")))
	resolve := ResolvePlain(statIdentity)
	want, _ := statIdentity(file)
	if r, err := resolve(file); err != nil || r.Exe != want || (r.Sealed && os.Getuid() != 0) {
		t.Errorf("a plain path: %+v %v, want %v not sealed", r, err, want)
	}
	for _, p := range []string{filepath.Join(dir, "openvpn"), filepath.Join(dir, "sbin", "python3"), filepath.Join(dir, "absent")} {
		if r, err := resolve(p); err == nil {
			t.Errorf("%s resolved to %+v, want an error", p, r)
		}
	}
	if _, err := ResolvePlain(func(string) (Exe, error) { return Exe{}, errChanged })(file); !errors.Is(err, errChanged) {
		t.Errorf("an identity error came back as %v", err)
	}
}

// TestResolvePlainSealsARootBinary: a binary the system installed is sealed.
func TestResolvePlainSealsARootBinary(t *testing.T) {
	for _, bin := range []string{"/usr/bin/bash", "/usr/bin/dash", "/usr/bin/env", "/bin/sh"} {
		var st unix.Stat_t
		if unix.Lstat(bin, &st) != nil || st.Uid != 0 || st.Nlink != 1 || st.Mode&unix.S_IFMT != unix.S_IFREG {
			continue
		}
		if r, err := ResolvePlain(statIdentity)(bin); err != nil || !r.Sealed {
			t.Errorf("%s: %+v %v, want sealed", bin, r, err)
		}
		return
	}
	t.Skip("no root-owned binary with one link at a known path here")
}

func TestSealed(t *testing.T) {
	reg := uint32(unix.S_IFREG)
	cases := []struct {
		st    unix.Stat_t
		flags int64
		want  bool
	}{
		{unix.Stat_t{Mode: reg | 0o755, Uid: 0, Nlink: 1}, 0, true},
		{unix.Stat_t{Mode: reg | 0o755, Uid: 0, Nlink: 1}, unix.ST_NOSUID, false},
		{unix.Stat_t{Mode: reg | 0o755, Uid: 0, Nlink: 1}, unix.ST_NODEV | unix.ST_NOEXEC, true},
		{unix.Stat_t{Mode: reg | 0o755, Uid: 0, Nlink: 2}, 0, false},
		{unix.Stat_t{Mode: reg | 0o755, Uid: 1000, Nlink: 1}, 0, false},
		{unix.Stat_t{Mode: reg | 0o775, Uid: 0, Nlink: 1}, 0, false},
		{unix.Stat_t{Mode: reg | 0o757, Uid: 0, Nlink: 1}, 0, false},
		{unix.Stat_t{Mode: unix.S_IFDIR | 0o755, Uid: 0, Nlink: 1}, 0, false},
	}
	for _, c := range cases {
		if got := sealed(c.st, c.flags); got != c.want {
			t.Errorf("sealed(mode %o uid %d nlink %d, flags %#x) = %v", c.st.Mode, c.st.Uid, c.st.Nlink, c.flags, got)
		}
	}
}

// TestResolvePlainRefusesANosuidMount: a file that would be sealed by its owner, links and mode
// is not sealed on a nosuid mount (a root-owned file under /run, a tmpfs mounted nosuid).
func TestResolvePlainRefusesANosuidMount(t *testing.T) {
	entries, _ := os.ReadDir("/run")
	for _, e := range entries {
		p := filepath.Join("/run", e.Name())
		var st unix.Stat_t
		var sfs unix.Statfs_t
		if unix.Lstat(p, &st) != nil || unix.Statfs(p, &sfs) != nil || sfs.Flags&unix.ST_NOSUID == 0 ||
			!sealed(st, 0) {
			continue
		}
		if r, err := ResolvePlain(statIdentity)(p); err != nil || r.Sealed {
			t.Errorf("%s on a nosuid mount: %+v %v, want not sealed", p, r, err)
		}
		return
	}
	t.Skip("no root-owned file with one link on a nosuid mount under /run here")
}

// TestSymlinkForgeryStaysOrdinary is the round-2 attack: ~/x/openvpn is a symlink to python3 in
// the host, and the process's exe link reads ~/x/openvpn because a mount of its own covers it.
// With the name openvpn listed, neither the forger nor any other python3 is a carrier.
func TestSymlinkForgeryStaysOrdinary(t *testing.T) {
	dir := t.TempDir()
	python := filepath.Join(dir, "python3")
	must(t, os.WriteFile(python, []byte("#!"), 0o755))
	link := filepath.Join(dir, "x", "openvpn")
	must(t, os.MkdirAll(filepath.Dir(link), 0o755))
	must(t, os.Symlink(python, link))
	key, err := statIdentity(python)
	must(t, err)
	src := Sources{Table: func() ([]Process, error) { return []Process{{Pid: 7002, Path: link}}, nil },
		Identity: func(Process) (Exe, error) { return key, nil }, Resolve: ResolvePlain(statIdentity)}
	for _, list := range []string{"openvpn\n", link + "\n"} {
		s := Scan(src, ParseList([]byte(list)))
		for _, pid := range []uint32{7002, 1} {
			f := Flow{Exe: key, Pid: pid, Addr: netip.MustParseAddr("203.0.113.7"), Proto: udp, Port: 9}
			if got := s.Classify(f); got != Ordinary {
				t.Errorf("list %q: pid %d is %q, want ordinary", list, pid, got)
			}
		}
	}
}

// TestNameEntryNeedsASealedFile: a name entry lists only a sealed file, so a user's own copy
// named like a listed program is not listed; a path entry needs no seal.
func TestNameEntryNeedsASealedFile(t *testing.T) {
	table := func() ([]Process, error) { return []Process{{Pid: 7003, Path: "/home/u/bin/openvpn"}}, nil }
	key := Exe{Ino: 7003}
	open := func(sealed bool) Sources {
		return Sources{Table: table, Identity: func(Process) (Exe, error) { return key, nil },
			Resolve: func(string) (Resolved, error) { return Resolved{Exe: key, Sealed: sealed}, nil }}
	}
	f := Flow{Exe: key, Pid: 7003, Addr: netip.MustParseAddr("203.0.113.7"), Proto: udp, Port: 9}
	cases := []struct {
		list   string
		sealed bool
		want   Class
	}{
		{"openvpn\n", false, Ordinary},
		{"openvpn\n", true, Transport},
		{"/home/u/bin/openvpn\n", false, Transport},
	}
	for _, c := range cases {
		if got := Scan(open(c.sealed), ParseList([]byte(c.list))).Classify(f); got != c.want {
			t.Errorf("list %q sealed %v: %q, want %q", c.list, c.sealed, got, c.want)
		}
	}
}

// TestFailedListCheckDropsTCP: a tun holder that the list names with tcp, at a path that does
// not resolve to its executable, carries UDP by its tun but not TCP.
func TestFailedListCheckDropsTCP(t *testing.T) {
	src := Sources{Table: func() ([]Process, error) {
		return []Process{{Pid: openvpn.pid, Path: openvpn.exe, Tun: []string{"tun0"}}}, nil
	}, Identity: func(Process) (Exe, error) { return openvpn.exeKey, nil }, Resolve: fakeResolve([]fixture{curl})}
	s := Scan(src, ParseList([]byte("openvpn tcp\n")))
	if got := s.Classify(flow(openvpn, "192.0.2.10", udp, 1194)); got != Transport {
		t.Errorf("UDP of the tun holder: %q, want transport", got)
	}
	if got := s.Classify(flow(openvpn, "192.0.2.10", tcp, 443)); got != Ordinary {
		t.Errorf("TCP of a holder whose list check failed: %q, want ordinary", got)
	}
}

// TestHolderOpensBeforeDescriptorsAreRead: the reader opens a process's holder before it reads
// the process's descriptors (here the fake holder removes them, as a process that exits in
// between would), and closes every holder it opened.
func TestHolderOpensBeforeDescriptorsAreRead(t *testing.T) {
	fx := []fixture{tailscaled, openvpn}
	root := fakeProc(t, fx)
	opened, closed := 0, 0
	open := func(pid uint32) Holder {
		opened++
		must(t, os.RemoveAll(filepath.Join(root, strconv.FormatUint(uint64(pid), 10), "fd")))
		return Holder{SameNet: func(int) bool { return true }, Close: func() { closed++ }}
	}
	procs, err := ProcTable(ProcReader{Root: root, Open: open, Now: time.Now})()
	if err != nil || len(procs) != 2 {
		t.Fatalf("procs %+v err %v", procs, err)
	}
	for _, p := range procs {
		if len(p.Tun) != 0 {
			t.Errorf("pid %d: descriptors read before its holder was opened: %q", p.Pid, p.Tun)
		}
	}
	if opened != 2 || closed != opened {
		t.Errorf("%d holders opened, %d closed, want 2 and 2", opened, closed)
	}
}

// TestIsTun: the tun device is a tun, a pipe and /dev/null are not.
func TestIsTun(t *testing.T) {
	var p [2]int
	must(t, unix.Pipe2(p[:], unix.O_CLOEXEC))
	defer func() { _ = unix.Close(p[0]); _ = unix.Close(p[1]) }()
	if isTun(p[0]) {
		t.Error("a pipe is a tun")
	}
	null, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	must(t, err)
	defer func() { _ = unix.Close(null) }()
	if isTun(null) {
		t.Error("/dev/null is a tun")
	}
	tun, err := unix.Open(tunPath, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no %s to open here: %v", tunPath, err)
	}
	defer func() { _ = unix.Close(tun) }()
	if !isTun(tun) {
		t.Error("the tun device is not a tun")
	}
}
