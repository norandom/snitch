package tunnel

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// TestForgedTunIsNoEvidence: a tun named tailscale0 whose device lives in another network
// namespace (the reviewer's spoof.py) makes no carrier, whatever the process sends.
func TestForgedTunIsNoEvidence(t *testing.T) {
	forged := hostile[0]
	fx := []fixture{forged}
	root := fakeProc(t, fx)
	calls := 0
	reader := ProcReader{Root: root, Open: fakeOpen(fx, &calls), Now: time.Now}
	s := Scan(Sources{Table: ProcTable(reader), Identity: ProcIdentity(root, fakeIdentity(fx)), Resolve: fakeResolve(fx)}, List{})
	if calls != 1 {
		t.Errorf("the namespace check ran %d times, want once", calls)
	}
	if got := s.Classify(flow(forged, "203.0.113.7", udp, 41641)); got != Ordinary {
		t.Errorf("the forged holder's UDP is %q, want ordinary", got)
	}
	if f := s.Facts(); len(f.Carriers) != 0 || len(f.Interfaces) != 0 {
		t.Errorf("facts %+v, want no carrier and no interface", f)
	}
}

// TestListedPathMustBeTheExecutable: a process whose exe link reads a listed path while its
// executable is another file (a bind mount in a mount namespace of its own) is not listed.
func TestListedPathMustBeTheExecutable(t *testing.T) {
	python := Exe{Ino: 6866, Dev: 8<<20 | 2}
	table := func() ([]Process, error) { return []Process{{Pid: 7001, Path: openvpn.exe}}, nil }
	for _, list := range []string{"openvpn\n", "/usr/sbin/openvpn tcp\n"} {
		src := Sources{Table: table, Identity: func(Process) (Exe, error) { return python, nil },
			Resolve: fakeResolve([]fixture{openvpn})}
		s := Scan(src, ParseList([]byte(list)))
		for _, pid := range []uint32{7001, 1} {
			f := Flow{Exe: python, Pid: pid, Addr: netip.MustParseAddr("203.0.113.7"), Proto: udp, Port: 9}
			if got := s.Classify(f); got != Ordinary {
				t.Errorf("list %q: python3 (pid %d) behind a forged %s is %q, want ordinary", list, pid, openvpn.exe, got)
			}
		}
		unresolvable := src
		unresolvable.Resolve = func(string) (Resolved, error) { return Resolved{}, errChanged }
		if got := Scan(unresolvable, ParseList([]byte(list))).Facts().Carriers; len(got) != 0 {
			t.Errorf("list %q: a path that does not resolve made carriers %q", list, got)
		}
	}
	src := Sources{Table: table, Identity: func(Process) (Exe, error) { return openvpn.exeKey, nil }, Resolve: fakeResolve([]fixture{openvpn})}
	if got := Scan(src, ParseList([]byte("openvpn\n"))).Classify(flow(openvpn, "203.0.113.7", udp, 1194)); got != Transport {
		t.Errorf("the real listed openvpn is %q, want transport", got)
	}
}

// TestPartialReadKeepsWhatItFound: a table read that stopped early keeps its carriers, marks
// the facts Partial and says why; a failed one keeps none.
func TestPartialReadKeepsWhatItFound(t *testing.T) {
	src := Sources{Identity: func(p Process) (Exe, error) { return tailscaled.exeKey, nil }, Resolve: fakeResolve(nil),
		Table: func() ([]Process, error) {
			return []Process{{Pid: tailscaled.pid, Path: tailscaled.exe, Tun: []string{"tailscale0"}}},
				fmt.Errorf("%w: stopped at its deadline of 2s", ErrPartial)
		}}
	s := Scan(src, List{})
	f := s.Facts()
	if !f.Partial || len(f.Problems) != 1 || f.Problems[0] != "process table read in part: stopped at its deadline of 2s" {
		t.Errorf("facts %+v", f)
	}
	if got := s.Classify(flow(tailscaled, "203.0.113.7", udp, 41641)); got != Transport {
		t.Errorf("a carrier of the partial read is %q, want transport", got)
	}
	if Scan(Sources{Identity: src.Identity, Resolve: src.Resolve, Table: fixtureTable}, List{}).Facts().Partial {
		t.Error("a whole read is marked partial")
	}
}

// TestReadStopsAtItsDeadline: the real reader stops when its clock passes the deadline, and its
// partial result makes nothing a carrier that the whole read does not.
func TestReadStopsAtItsDeadline(t *testing.T) {
	fx := allFixtures()
	root := fakeProc(t, fx)
	list := ParseList([]byte("/usr/bin/curl\n"))
	clock := time.Unix(0, 0)
	now := func() time.Time { clock = clock.Add(500 * time.Millisecond); return clock }
	calls := 0
	scan := func(now func() time.Time) *State {
		reader := ProcReader{Root: root, Open: fakeOpen(fx, &calls), Now: now}
		return Scan(Sources{Table: ProcTable(reader), Identity: ProcIdentity(root, fakeIdentity(fx)), Resolve: fakeResolve(fx)}, list)
	}
	part, whole := scan(now), scan(time.Now)
	want := "process table read in part: stopped at its deadline of 2s"
	if f := part.Facts(); !f.Partial || len(f.Problems) != 1 || f.Problems[0] != want {
		t.Errorf("facts %+v, want partial with %q", f, want)
	}
	if whole.Facts().Partial || len(part.Facts().Carriers) >= len(whole.Facts().Carriers) {
		t.Errorf("carriers %q of the partial read, %q of the whole", part.Facts().Carriers, whole.Facts().Carriers)
	}
	for _, c := range fixtureCases() {
		if part.Classify(c.f) == Transport && whole.Classify(c.f) != Transport {
			t.Errorf("%s: transport only in the partial read", c.what)
		}
	}
}

// TestDescriptorBoundMakesThePartial: a process with more than maxFds descriptors is read up to
// the bound and the read is partial.
func TestDescriptorBoundMakesThePartial(t *testing.T) {
	links := map[int]string{}
	for i := range maxFds + 1 {
		links[i] = "socket:[1]"
	}
	fx := []fixture{{pid: 800, exe: "/opt/many", exeKey: Exe{Ino: 800}, links: links}}
	calls := 0
	procs, err := ProcTable(ProcReader{Root: fakeProc(t, fx), Open: fakeOpen(fx, &calls), Now: time.Now})()
	if !errors.Is(err, ErrPartial) || len(procs) != 1 || !strings.Contains(err.Error(), "more than 4096 descriptors") {
		t.Errorf("procs %+v, err %v", procs, err)
	}
}

// TestNamespaceChecksAreBounded: past maxChecks per read, a tun descriptor is not checked and
// is no evidence, and the read is partial.
func TestNamespaceChecksAreBounded(t *testing.T) {
	var fx []fixture
	for i := range maxChecks + 6 {
		fx = append(fx, fixture{pid: uint32(100 + i), exe: fmt.Sprintf("/opt/vpn%d", i), exeKey: Exe{Ino: uint64(100 + i)},
			links: map[int]string{3: tunPath}, fdinfo: map[int]string{3: tunInfo("0", "02", fmt.Sprintf("tun%d", i))}})
	}
	calls := 0
	procs, err := ProcTable(ProcReader{Root: fakeProc(t, fx), Open: fakeOpen(fx, &calls), Now: time.Now})()
	if !errors.Is(err, ErrPartial) || !strings.Contains(err.Error(), "more than 64 tun descriptors") {
		t.Errorf("err %v, want a partial read", err)
	}
	holders := 0
	for _, p := range procs {
		if len(p.Tun) > 0 {
			holders++
		}
	}
	if calls != maxChecks || holders != maxChecks {
		t.Errorf("%d checks and %d holders of %d, want %d of each", calls, holders, len(fx), maxChecks)
	}
}

// TestMultiqueueIsCheckedOnce: further descriptors of an interface already found are not
// checked again.
func TestMultiqueueIsCheckedOnce(t *testing.T) {
	q := tunInfo("0", "02", "mq0")
	fx := []fixture{{pid: 900, exe: "/opt/mq", exeKey: Exe{Ino: 900},
		links: map[int]string{3: tunPath, 4: tunPath, 5: tunPath}, fdinfo: map[int]string{3: q, 4: q, 5: q}}}
	calls := 0
	procs, err := ProcTable(ProcReader{Root: fakeProc(t, fx), Open: fakeOpen(fx, &calls), Now: time.Now})()
	if err != nil || len(procs) != 1 || strings.Join(procs[0].Tun, ",") != "mq0" || calls != 1 {
		t.Errorf("procs %+v err %v after %d checks, want mq0 after one", procs, err, calls)
	}
}
