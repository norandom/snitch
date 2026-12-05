package tunnel

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestProcTableReadsTheFixtures(t *testing.T) {
	fx := allFixtures()
	calls := 0
	procs, err := ProcTable(ProcReader{Root: fakeProc(t, fx), Open: fakeOpen(fx, &calls), Now: time.Now})()
	if err != nil {
		t.Fatal(err)
	}
	if len(procs) != len(fx) {
		t.Fatalf("read %d processes, want %d (entries that are not processes skipped): %+v", len(procs), len(fx), procs)
	}
	want := map[uint32][]string{tailscaled.pid: {"tailscale0"}, openvpn.pid: {"tun0"}, wireguardGo.pid: {"wg0"}, boringtun.pid: {"wg1"}}
	for _, p := range procs {
		if !slices.Equal(p.Tun, want[p.Pid]) {
			t.Errorf("pid %d (%s): tun %q, want %q", p.Pid, p.Path, p.Tun, want[p.Pid])
		}
	}
}

func TestProcTableMissingRoot(t *testing.T) {
	r := ProcReader{Root: filepath.Join(t.TempDir(), "absent"), Open: OpenHolder, Now: time.Now}
	if _, err := ProcTable(r)(); err == nil {
		t.Error("a missing proc root read without an error")
	}
}

func TestProcIdentityRefusesAChangedExecutable(t *testing.T) {
	fx := []fixture{tailscaled, curl}
	root := fakeProc(t, fx)
	identity := ProcIdentity(root, fakeIdentity(fx))
	if k, err := identity(Process{Pid: tailscaled.pid, Path: tailscaled.exe}); err != nil || k != tailscaled.exeKey {
		t.Errorf("identity of tailscaled: %v %v", k, err)
	}
	link := filepath.Join(root, strconv.FormatUint(uint64(tailscaled.pid), 10), "exe")
	must(t, os.Remove(link))
	must(t, os.Symlink(curl.exe, link))
	if _, err := identity(Process{Pid: tailscaled.pid, Path: tailscaled.exe}); !errors.Is(err, errChanged) {
		t.Errorf("an exec during the scan: err %v, want errChanged", err)
	}
	if _, err := identity(Process{Pid: 99999, Path: tailscaled.exe}); err == nil {
		t.Error("a process that is gone has an identity")
	}
}

func TestInterfaceOf(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{tunInfo("58", "02104002", "tailscale0"), "tailscale0", true},
		{tunInfo("0", "02100002", ""), "", false},
		{"pos:\t0\nflags:\t02\n", "", false},
		{tunInfo("0", "02", "wg0") + "iff:\twg0\n", "", false},
		{tunInfo("0", "02", "abcdefghijklmno"), "abcdefghijklmno", true},
		{tunInfo("0", "02", "abcdefghijklmnop"), "", false},
		{"iff: wg0\n", "", false},
		{"iff:\twg0", "wg0", true},
		{"iff:\t..\n", "", false},
		{"iff:\twg\xff\n", "", false},
	}
	for _, c := range cases {
		if got, ok := interfaceOf([]byte(c.in)); got != c.want || ok != c.ok {
			t.Errorf("interfaceOf(%q) = %q %v, want %q %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestReadBounded(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	must(t, os.WriteFile(p, make([]byte, 10), 0o644))
	if b, err := readBounded(p, 10); err != nil || len(b) != 10 {
		t.Errorf("10 of 10 bytes: %d %v", len(b), err)
	}
	if _, err := readBounded(p, 9); err == nil {
		t.Error("a file over the bound was read")
	}
}

// TestRealProcShowsAnUnattachedTun reads this test process through the real /proc: it is in
// the table under its own executable, and a /dev/net/tun it opened without attaching an
// interface (no privilege needed) is no tun device.
func TestRealProcShowsAnUnattachedTun(t *testing.T) {
	tun, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no /dev/net/tun to open here: %v", err)
	}
	defer func() { _ = tun.Close() }()
	self, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Skipf("no /proc here: %v", err)
	}
	procs, err := ProcTable(ProcReader{Root: "/proc", Open: OpenHolder, Now: time.Now})()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range procs {
		if p.Pid == uint32(os.Getpid()) {
			if p.Path != self || len(p.Tun) != 0 {
				t.Errorf("this process read as %+v, want path %s and no tun device", p, self)
			}
			return
		}
	}
	t.Errorf("this process (pid %d) is not in the table of %d processes", os.Getpid(), len(procs))
}
