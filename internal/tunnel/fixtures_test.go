// fixtures_test.go: process fixtures for the tunnel tests and a builder that lays them out as a
// fake proc root (exe and fd links, fdinfo files) for the real reader.
//
// Provenance. Captured on Linux 7.3.4 (2026-12-05) by starting each program unprivileged in a
// user and network namespace (`unshare -rn`) and reading its /proc entries: tailscaled 1.104.7
// (`--tun=tailscale0 --state=mem:`), OpenVPN 2.7.0 (`--dev tun`, a static key, a peer at
// 192.0.2.10:1194) and a bare open of /dev/net/tun by python3 with no TUNSETIFF (the "iff:\t"
// line with an empty name). The fdinfo text, the descriptor numbers and links, and the pids of
// tailscaled and openvpn are as captured, except the paths of log files (the capture's own and
// those under the capturing user's home), which were replaced; python3's pid, its descriptors
// 0 to 2 and every Exe key are invented, as none was captured. Modelled, not captured (neither
// program is installed here): wireguard-go (its daemonised child gets the tun descriptor as
// fd 3 and the UAPI socket as fd 4, golang.zx2c4.com/wireguard main.go) and boringtun-cli;
// their fdinfo follows the captured format with their own interface names. The non-carrier
// curl and the hostile processes are modelled.
package tunnel

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// fixture is one process as /proc shows it: its executable, its descriptors' links and the
// fdinfo text of those descriptors that have one in the fixture. foreign marks a process whose
// tun devices live in another network namespace, as the fake holder reports them.
type fixture struct {
	pid     uint32
	exe     string
	exeKey  Exe
	links   map[int]string
	fdinfo  map[int]string
	foreign bool
}

func tunInfo(pos, flags, iff string) string {
	return "pos:\t" + pos + "\nflags:\t" + flags + "\nmnt_id:\t32\nino:\t137\niff:\t" + iff + "\n"
}

var (
	tailscaled = fixture{pid: 3034745, exe: "/usr/sbin/tailscaled", exeKey: Exe{Ino: 1311, Dev: 8<<20 | 2},
		links: map[int]string{0: "/dev/null", 1: "/var/log/tailscaled.out", 2: "/var/log/tailscaled.out",
			3: "socket:[11884707]", 4: "anon_inode:[eventpoll]", 5: "anon_inode:[eventfd]",
			6: "/var/lib/tailscale/tailscaled.log1.txt", 7: "/var/lib/tailscale/tailscaled.log2.txt",
			8: "socket:[11884712]", 9: "socket:[11881710]", 10: "/dev/net/tun", 11: "socket:[11878377]",
			12: "pipe:[11878378]", 13: "pipe:[11878378]", 14: "socket:[11883058]", 15: "socket:[11883059]",
			16: "socket:[11883061]"},
		fdinfo: map[int]string{10: tunInfo("58", "02104002", "tailscale0")}}
	openvpn = fixture{pid: 3034653, exe: "/usr/sbin/openvpn", exeKey: Exe{Ino: 2422, Dev: 8<<20 | 2},
		links:  map[int]string{0: "/dev/null", 1: "/var/log/openvpn.log", 2: "/var/log/openvpn.log", 3: "/dev/net/tun", 4: "socket:[11880127]"},
		fdinfo: map[int]string{3: tunInfo("48", "02104002", "tun0")}}
	wireguardGo = fixture{pid: 2210, exe: "/usr/bin/wireguard-go", exeKey: Exe{Ino: 3533, Dev: 8<<20 | 2},
		links: map[int]string{0: "/dev/null", 1: "/dev/null", 2: "/dev/null", 3: "/dev/net/tun", 4: "socket:[52001]",
			5: "anon_inode:[eventpoll]", 6: "socket:[52003]", 7: "socket:[52004]"},
		fdinfo: map[int]string{3: tunInfo("0", "04002", "wg0")}}
	boringtun = fixture{pid: 2311, exe: "/usr/local/bin/boringtun-cli", exeKey: Exe{Ino: 4644, Dev: 8<<20 | 3},
		links:  map[int]string{0: "/dev/null", 1: "/dev/null", 2: "/dev/null", 3: "socket:[53001]", 4: "/dev/net/tun", 5: "socket:[53002]"},
		fdinfo: map[int]string{4: tunInfo("0", "02004002", "wg1")}}
	curl = fixture{pid: 4242, exe: "/usr/bin/curl", exeKey: Exe{Ino: 5755, Dev: 8<<20 | 2},
		links: map[int]string{0: "/dev/pts/1", 1: "/dev/pts/1", 2: "/dev/pts/1", 3: "socket:[54001]"}}
	unattached = fixture{pid: 4343, exe: "/usr/bin/python3.13", exeKey: Exe{Ino: 6866, Dev: 8<<20 | 2},
		links:  map[int]string{0: "/dev/pts/1", 1: "/dev/pts/1", 2: "/dev/pts/1", 3: "/dev/net/tun"},
		fdinfo: map[int]string{3: tunInfo("0", "02100002", "")}}
)

// hostile are processes whose evidence must not make a carrier: two iff lines, an escape in
// the name, a name of 16 bytes, a tun link without fdinfo, an iff line on a descriptor that is
// not the tun device, and a tun named tailscale0 created in a namespace of the process's own and
// passed to it (the reviewer's spoof.py; its fdinfo is what that script printed).
var hostile = []fixture{
	{pid: 5006, exe: "/usr/bin/python3.13", exeKey: unattached.exeKey, foreign: true,
		links: map[int]string{3: "socket:[2]", 4: "socket:[3]", 5: "/dev/net/tun"}, fdinfo: map[int]string{5: tunInfo("0", "02", "tailscale0")}},
	{pid: 5001, exe: "/tmp/a", exeKey: Exe{Ino: 9001, Dev: 1},
		links: map[int]string{3: "/dev/net/tun"}, fdinfo: map[int]string{3: tunInfo("0", "02", "tun9") + "iff:\ttun8\n"}},
	{pid: 5002, exe: "/tmp/b", exeKey: Exe{Ino: 9002, Dev: 1},
		links: map[int]string{3: "/dev/net/tun"}, fdinfo: map[int]string{3: tunInfo("0", "02", "t\x1b[2J")}},
	{pid: 5003, exe: "/tmp/c", exeKey: Exe{Ino: 9003, Dev: 1},
		links: map[int]string{3: "/dev/net/tun"}, fdinfo: map[int]string{3: tunInfo("0", "02", "abcdefghijklmnop")}},
	{pid: 5004, exe: "/tmp/d", exeKey: Exe{Ino: 9004, Dev: 1}, links: map[int]string{3: "/dev/net/tun"}},
	{pid: 5005, exe: "/tmp/e", exeKey: Exe{Ino: 9005, Dev: 1},
		links: map[int]string{3: "socket:[1]"}, fdinfo: map[int]string{3: tunInfo("0", "02", "tun7")}},
}

// allFixtures is every fixture the fake proc root holds.
func allFixtures() []fixture {
	return append([]fixture{tailscaled, openvpn, wireguardGo, boringtun, curl, unattached}, hostile...)
}

// fakeProc lays the fixtures out under a temporary root, with entries that are not processes
// beside them, and returns the root.
func fakeProc(t *testing.T, fixtures []fixture) string {
	t.Helper()
	root := t.TempDir()
	for _, name := range []string{"self", "net", "sys", "007"} {
		must(t, os.MkdirAll(filepath.Join(root, name, "fd"), 0o755))
	}
	for _, f := range fixtures {
		dir := filepath.Join(root, strconv.FormatUint(uint64(f.pid), 10))
		must(t, os.MkdirAll(filepath.Join(dir, "fd"), 0o755))
		must(t, os.MkdirAll(filepath.Join(dir, "fdinfo"), 0o755))
		must(t, os.Symlink(f.exe, filepath.Join(dir, "exe")))
		for fd, target := range f.links {
			must(t, os.Symlink(target, filepath.Join(dir, "fd", strconv.Itoa(fd))))
		}
		for fd, text := range f.fdinfo {
			must(t, os.WriteFile(filepath.Join(dir, "fdinfo", strconv.Itoa(fd)), []byte(text), 0o644))
		}
	}
	return root
}

// fakeOpen is the holder of the fixtures: a fixture's devices are in the daemon's namespace
// unless it is foreign. It counts the checks, and the holders it opened and that were closed.
func fakeOpen(fixtures []fixture, calls *int) func(uint32) Holder {
	foreign := map[uint32]bool{}
	for _, f := range fixtures {
		foreign[f.pid] = f.foreign
	}
	return func(pid uint32) Holder {
		return Holder{SameNet: func(int) bool {
			*calls++
			return !foreign[pid]
		}, Close: func() {}}
	}
}

// fakeResolve resolves a path in the daemon's namespace to the fixture executable at it, sealed
// unless the test says otherwise.
func fakeResolve(fixtures []fixture) func(string) (Resolved, error) {
	keys := map[string]Exe{}
	for _, f := range fixtures {
		keys[f.exe] = f.exeKey
	}
	return func(path string) (Resolved, error) {
		if k, ok := keys[path]; ok {
			return Resolved{Exe: k, Sealed: true}, nil
		}
		return Resolved{}, os.ErrNotExist
	}
}

// fakeIdentity resolves a fake root's exe link by its target, as the rules package's resolver
// would resolve the real file.
func fakeIdentity(fixtures []fixture) func(string) (Exe, error) {
	keys := map[string]Exe{}
	for _, f := range fixtures {
		keys[f.exe] = f.exeKey
	}
	return func(link string) (Exe, error) {
		target, err := os.Readlink(link)
		if err != nil {
			return Exe{}, err
		}
		k, ok := keys[target]
		if !ok {
			return Exe{}, os.ErrNotExist
		}
		return k, nil
	}
}

// scanFixtures scans a fake root of all fixtures with the real reader and the given list.
func scanFixtures(t *testing.T, list List) *State {
	t.Helper()
	fx := allFixtures()
	root := fakeProc(t, fx)
	calls := 0
	reader := ProcReader{Root: root, Open: fakeOpen(fx, &calls), Now: time.Now}
	return Scan(Sources{Table: ProcTable(reader), Identity: ProcIdentity(root, fakeIdentity(fx)), Resolve: fakeResolve(fx)}, list)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
