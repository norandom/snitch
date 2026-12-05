package main

import (
	"net/netip"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/rules"
	"github.com/norandom/snitch/internal/tunnel"
)

// tunnelfacts_test.go: the pump marks tunnel traffic (desktop-split 5.3, Req 7.1, 7.4, 7.7).

// The pump marks a carrier's transport and an application's inner flow with its interface, and
// leaves a carrier's DNS (never transport, never inner) and an ordinary flow unmarked; every
// event keeps the kernel's verdict.
func TestPumpMarksTransportAndInnerFlows(t *testing.T) {
	freshPaths(t)
	rig := newTunnelRig(t)
	rig.scan()
	d, r := newPumpRig(t)
	d.api.tunnel = rig.side
	for _, e := range tunnelFlows() {
		d.onRecord(rawOf(e, 0))
	}
	want := [][2]string{{api.TunnelTransport, ""}, {api.TunnelInner, "tailscale0"}, {"", ""}, {"", ""}}
	equal(t, "events", len(r.events), len(want))
	for i, e := range r.events {
		if got := [2]string{e.Tunnel, e.TunnelVia}; got != want[i] {
			t.Fatalf("event %d (%s:%d): class %q, want %q", i, e.Addr, e.Port, got, want[i])
		}
		equal(t, "verdict", e.Verdict, verdictWireOf(tunnelFlows()[i].Verdict))
	}
}

// Before the first scan nothing is marked, not even a flow routed into the tunnel: until the
// carriers are known, a carrier's own flow could not be told from an application's.
func TestNothingIsMarkedBeforeTheFirstScan(t *testing.T) {
	freshPaths(t)
	rig := newTunnelRig(t)
	rig.side.routes.Refresh()
	d, r := newPumpRig(t)
	d.api.tunnel = rig.side
	for _, e := range tunnelFlows() {
		d.onRecord(rawOf(e, 0))
	}
	for _, e := range r.events {
		if e.Tunnel != "" || e.TunnelVia != "" {
			t.Fatalf("before a scan: %+v", e)
		}
	}
}

// Req 7.7: the same records through a daemon with the tunnel state and one without give the same
// events, the same rows of the API's table and the same learned file, in every field but the class
// and the clock's; and the run with the state did mark, so the comparison is not of two unmarked
// runs. Each record is sent twice, so a duplicate the dedupe treats differently shows too. The
// daemon is wired as startup wires it (setupLearning, then installAPI: the server's Emit and table,
// the learner's sink and its file), so code added to that wiring runs here; code added to startup
// itself or to a job does not. The pump writes no map: the maps are written by the reloader from
// the rules files and by the DNS tap, which the pump does not reach (the source guard pins that),
// so the learned file is what a run could change.
func TestVerdictsAndRowsIdenticalWithAndWithoutTunnelState(t *testing.T) {
	freshPaths(t)
	rig := newTunnelRig(t)
	rig.scan()
	plain, withState := pumpRun(t, nil), pumpRun(t, rig.side)
	marked := 0
	for i := range withState.events {
		if withState.events[i].Tunnel != "" {
			marked++
		}
		withState.events[i].Tunnel, withState.events[i].TunnelVia = "", ""
	}
	for i := range withState.rows {
		withState.rows[i].Tunnel, withState.rows[i].TunnelVia = "", ""
	}
	if marked != 4 {
		t.Fatalf("the run with the tunnel state marked %d events, want 4 (two flows, each sent twice)", marked)
	}
	for _, c := range []struct {
		what        string
		plain, with any
	}{{"events", plain.events, withState.events}, {"rows", plain.rows, withState.rows},
		{"learned rules", plain.learned, withState.learned}} {
		if !reflect.DeepEqual(c.plain, c.with) {
			t.Fatalf("%s differ beyond the class:\n%+v\n%+v", c.what, c.plain, c.with)
		}
	}
	if len(plain.rows) != 4 || len(plain.learned) == 0 {
		t.Fatalf("rows %d, learned rules %d: the run fed neither the table nor the learner", len(plain.rows), len(plain.learned))
	}
}

// pumpResult is what one run decided and recorded, the clock's fields zeroed.
type pumpResult struct {
	events  []api.Event
	rows    []api.Entry
	learned []rules.Rule
}

// pumpRun wires a daemon as startup does, sends each tunnel flow twice through onRecord with side
// (nil: none), flushes the learner to its file and reads back what every part recorded.
func pumpRun(t *testing.T, side *tunnelSide) pumpResult {
	t.Helper()
	d := &daemon{cfg: config{learn: true, learned: filepath.Join(t.TempDir(), "learned.toml"), source: sourceFlag},
		log: func(string) {}}
	d.st.publish(fakeSnap(t))
	if err := d.setupLearning(); err != nil {
		t.Fatal(err)
	}
	d.installAPI(apiState{kill: func() bool { return false }, rulesErr: func() (time.Time, error) { return time.Time{}, nil },
		started: time.Now()})
	d.api.tunnel = side
	var out pumpResult
	emit := d.emit
	d.emit = func(e api.Event) { out.events = append(out.events, e); emit(e) }
	for _, e := range append(tunnelFlows(), tunnelFlows()...) {
		d.onRecord(rawOf(e, 0))
	}
	if err := d.learn.flush(); err != nil {
		t.Fatal(err)
	}
	if f, err := rules.Load(d.cfg.learned); err == nil {
		out.learned = f.Rules
	}
	out.rows = d.api.table.Changed(time.Time{})
	for i := range out.events {
		out.events[i].Time = time.Time{}
	}
	for i := range out.rows {
		r := &out.rows[i]
		r.FirstSeen, r.LastSeen, r.LastAllowed, r.LastBlocked, r.Rate = "", "", "", "", 0
	}
	for i := range out.learned {
		out.learned[i].First, out.learned[i].Last, out.learned[i].Source = time.Time{}, time.Time{}, ""
	}
	return out
}

// mark writes the class and nothing else: the event it returns equals the one it was given in
// every other field.
func TestMarkChangesOnlyTheClass(t *testing.T) {
	freshPaths(t)
	rig := newTunnelRig(t)
	rig.scan()
	snap := fakeSnap(t)
	for _, e := range tunnelFlows() {
		ev := withTrace(toEvent(&e, snap, noProc, rig.clock.now(), nil), &e, snap, noProc)
		got := rig.side.mark(ev, &e)
		got.Tunnel, got.TunnelVia = "", ""
		if !reflect.DeepEqual(got, ev) {
			t.Fatalf("mark changed more than the class:\n%+v\n%+v", got, ev)
		}
	}
	var none *tunnelSide
	e := tunnelFlows()[0]
	if ev := toEvent(&e, snap, noProc, rig.clock.now(), nil); !reflect.DeepEqual(none.mark(ev, &e), ev) {
		t.Fatal("a nil side marks nothing")
	}
}

// An inner flow is sent with its interface or not at all: when the route changes between the
// class's lookup and the interface's (the watcher reports a change, the cache empties, the second
// lookup answers the uplink), the event goes out ordinary, never inner without tunnelVia.
func TestInnerWithoutAnInterfaceGoesOutOrdinary(t *testing.T) {
	freshPaths(t)
	rig := newTunnelRig(t)
	rig.scan()
	var calls atomic.Int32
	var moved atomic.Bool
	rig.side.routes = tunnel.NewRoutes(tunnel.RouteSources{Links: rig.readLinks, Now: rig.clock.now,
		Route: func(netip.Addr) (int32, error) {
			if calls.Add(1) == 1 {
				moved.Store(true) // the route moves right after the first answer
				return 5, nil
			}
			return 2, nil
		},
		Changed: func() bool { return moved.Swap(false) }})
	rig.side.routes.Refresh()
	e := tunnelFlows()[1] // curl to 100.100.1.2: inner by the first lookup
	ev := rig.side.mark(toEvent(&e, fakeSnap(t), noProc, rig.clock.now(), nil), &e)
	if ev.Tunnel != "" || ev.TunnelVia != "" || calls.Load() != 2 {
		t.Fatalf("class %q via %q after %d lookups; want ordinary after 2", ev.Tunnel, ev.TunnelVia, calls.Load())
	}
}
