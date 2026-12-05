package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/clean"
	"github.com/norandom/snitch/internal/tunnel"
)

// tunnelstatus_test.go: the status section and the status record's tunnels line (desktop-split
// 5.3): the three hosts of the report (tailscaled, nothing, an unprivileged daemon), the kernel
// WireGuard note, and the rule for which scan classifies.

// A host with tailscaled: its executable is the carrier holding tailscale0, which is the tunnel
// interface; the line names them with the scan's time.
func TestStatusOfAHostWithTailscaled(t *testing.T) {
	rig := newTunnelRig(t)
	rig.scan()
	s := rig.side.status()
	want := api.TunnelStatus{Carriers: []string{"/usr/sbin/tailscaled"}, Held: []string{"tailscale0"},
		Interfaces: []string{"tailscale0"}, Holders: "capabilities present", Scanned: "2026-12-05T10:00:00Z"}
	if !statusEqual(s, want) {
		t.Fatalf("status %+v, want %+v", *s, want)
	}
	equal(t, "line", tunnelLines(s),
		"carriers /usr/sbin/tailscaled; held tailscale0; interfaces tailscale0; holders capabilities present; scanned 2026-12-05T10:00:00Z")
}

// A host with nothing, and a daemon that has not scanned yet: lists present and empty, the
// problem saying why nothing is marked.
func TestStatusOfAHostWithNothing(t *testing.T) {
	rig := newTunnelRig(t)
	if s := rig.side.status(); s.Scanned != "" || len(s.Carriers) != 0 || s.Carriers == nil ||
		!slices.Equal(s.Problems, []string{"no process scan has finished: nothing is marked yet"}) {
		t.Fatalf("before a scan: %+v", *s)
	}
	rig.procs, rig.links = nil, nil
	rig.scan()
	s := rig.side.status()
	equal(t, "line", tunnelLines(s), "carriers none; held none; interfaces none; holders capabilities present; scanned 2026-12-05T10:00:00Z")
	if s.Problems != nil {
		t.Fatalf("problems on a quiet host: %q", s.Problems)
	}
}

// An unprivileged daemon recognises no tun holder: the status says so instead of staying silent.
func TestStatusOfAnUnprivilegedDaemon(t *testing.T) {
	rig := newTunnelRig(t)
	rig.why = holderProbe(fakeProc("CapEff:\t0000000000000000\n", "1\n"))
	rig.procs[0].Tun = nil // what the real reader returns when every check is refused
	rig.scan()
	s := rig.side.status()
	want := "not checked: the daemon lacks CAP_SYS_PTRACE and CAP_NET_ADMIN; only listed programs are carriers"
	equal(t, "holders", s.Holders, want)
	if !slices.Contains(s.Problems, "tun interface tailscale0 has no recognised holder (another network namespace, "+
		"a persistent device, or a refused check); its holder's traffic counts as ordinary unless the holder is listed") {
		t.Fatalf("a tun interface nobody is recognised holding is an observation: %q", s.Problems)
	}
	if !strings.Contains(tunnelLines(s), "carriers none; held none; interfaces tailscale0; holders "+want) {
		t.Fatalf("line %q", tunnelLines(s))
	}
}

// fakeProc answers /proc/self/status and Yama's ptrace_scope.
func fakeProc(status, yama string) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) {
		switch p {
		case "/proc/self/status":
			return []byte("Name:\tsnitchd\n" + status), nil
		case "/proc/sys/kernel/yama/ptrace_scope":
			return []byte(yama), nil
		}
		return nil, errors.New("no such file")
	}
}

func TestHolderProbe(t *testing.T) {
	for _, c := range []struct{ status, yama, want string }{
		{"CapEff:\t000001ffffffffff\n", "1\n", ""},
		{"CapEff:\t000001ffffffffff\n", "3\n", "Yama ptrace_scope 3 lets no process take another's descriptors"},
		{"CapEff:\t0000000000001000\n", "0\n", "the daemon lacks CAP_SYS_PTRACE"},
		{"CapEff:\t0000000000080000\n", "0\n", "the daemon lacks CAP_NET_ADMIN"},
		{"CapEff:\tzz\n", "0\n", "capabilities not read: no CapEff line"},
		{"", "0\n", "capabilities not read: no CapEff line"},
	} {
		equal(t, c.status+c.yama, holderProbe(fakeProc(c.status, c.yama)), c.want)
	}
	if got := holderProbe(func(string) ([]byte, error) { return nil, errors.New("gone") }); got != "capabilities not read: gone" {
		t.Fatalf("unreadable status: %q", got)
	}
}

// Kernel WireGuard: the note, the interface among the tunnels and the wireguard list; a problem
// with a control character in it is cleaned, and every fact line keeps to one line.
func TestStatusNamesKernelWireGuardAndCleansProblems(t *testing.T) {
	rig := newTunnelRig(t)
	rig.links = append(rig.links, tunnel.Link{Index: 7, Name: "wg0", Kind: tunnel.KindWireGuard})
	rig.tableE = errors.New("bad\x1b[31m read")
	rig.scan()
	s := rig.side.status()
	if !slices.Equal(s.WireGuard, []string{"wg0"}) || !strings.HasPrefix(s.Note, "kernel WireGuard (wg0): ") {
		t.Fatalf("wireguard %q note %q", s.WireGuard, s.Note)
	}
	lines := strings.Split(tunnelLines(s), "\t")
	if len(lines) != 4 || lines[1] != "note: "+s.Note || !strings.HasPrefix(lines[2], "problem: tun interface tailscale0 has no recognised holder") ||
		!strings.HasPrefix(lines[3], "problem: process table not read: bad·[31m read") {
		t.Fatalf("lines %q", lines)
	}
}

// The scan that classifies: a complete scan stays in use over a newer cut-short one for
// tunnelKeep, then the newest is used, and once that is tunnelKeep old none is; the status names
// each state.
func TestACompleteScanOutlivesACutShortOneForABoundedTime(t *testing.T) {
	rig := newTunnelRig(t)
	rig.scan()
	good := rig.side.newest.Load()
	rig.clock.advance(10 * time.Second)
	rig.tableE, rig.procs = errors.New("cut"), nil
	rig.scan()
	cut := rig.side.newest.Load()
	if rig.side.inUse(rig.clock.now()) != good || len(rig.side.status().Carriers) != 1 {
		t.Fatal("a cut-short scan does not replace a fresh complete one")
	}
	if p := rig.side.status().Problems; !strings.Contains(p[0], "was cut short or failed: the complete scan of 2026-12-05T10:00:00Z classifies") {
		t.Fatalf("problems %q", p)
	}
	rig.clock.advance(tunnelKeep - 10*time.Second)
	if rig.side.inUse(rig.clock.now()) != cut {
		t.Fatal("past tunnelKeep the newest scan classifies")
	}
	rig.clock.advance(10 * time.Second)
	if rig.side.inUse(rig.clock.now()) != nil || rig.side.state(rig.clock.now()) != nil {
		t.Fatal("a scan tunnelKeep old classifies nothing")
	}
	if p := rig.side.status().Problems; !strings.Contains(p[0], "is older than 60s: nothing is marked") {
		t.Fatalf("problems %q", p)
	}
}

// The status reply carries the section beside the others; a daemon without the classification
// (no API) has none, and its record has no tunnels line.
func TestFactsAndRecordCarryTheSection(t *testing.T) {
	var logs []string
	d := newAPIDaemon(t, sourceFlag, &logs)
	if d.facts().Tunnels != nil || d.tunnelsLine() != "" {
		t.Fatal("no tunnel side, no section and no line")
	}
	rig := newTunnelRig(t)
	rig.scan()
	d.api.tunnel = rig.side
	if s := d.facts().Tunnels; s == nil || !slices.Equal(s.Carriers, []string{"/usr/sbin/tailscaled"}) {
		t.Fatalf("section %+v", s)
	}
	equal(t, "record line", d.tunnelsLine(), tunnelLines(rig.side.status()))
}

// statusEqual compares the section as the wire carries it.
func statusEqual(s *api.TunnelStatus, w api.TunnelStatus) bool {
	return s != nil && string(api.Encode(s)) == string(api.Encode(w))
}

// The status's bounds: a list shows 32 items and a problem counts the rest; a string is cut to
// 240 cells; the problems show 32 and one more that counts the rest.
func TestStatusBounds(t *testing.T) {
	rig := newTunnelRig(t)
	for i := range 40 {
		rig.links = append(rig.links, tunnel.Link{Index: int32(10 + i), Name: fmt.Sprintf("tun%02d", i), Kind: tunnel.KindTun})
	}
	rig.tableE = errors.New(strings.Repeat("x", 400))
	rig.scan()
	s := rig.side.status()
	if len(s.Interfaces) != maxTunnelItems || !slices.Contains(s.Problems, "9 more tunnel interfaces not shown") {
		t.Fatalf("%d interfaces shown, problems %q", len(s.Interfaces), s.Problems)
	}
	for _, p := range s.Problems {
		if w := clean.Width(clean.Text(p)); w > maxTunnelText {
			t.Fatalf("a problem of %d cells: %q", w, p)
		}
	}
	many := make([]string, 40)
	for i := range many {
		many[i] = fmt.Sprint("problem ", i)
	}
	shownProblems, more := shown(many, "problems", nil)
	if len(shownProblems) != maxTunnelItems || !slices.Equal(more, []string{"8 more problems not shown"}) {
		t.Fatalf("%d problems shown, then %q", len(shownProblems), more)
	}
	equal(t, "bounds", [2]int{maxTunnelItems, maxTunnelText}, [2]int{32, 240})
}
