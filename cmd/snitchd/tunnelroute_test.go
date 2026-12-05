package main

import (
	"errors"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// tunnelroute_test.go: what a route lookup can cost the pump (desktop-split 5.3; 5.2's limit 6).

var tailnetAddr = netip.MustParseAddr("100.100.1.2")

// A lookup that answers in time passes its answer through and is charged what it took.
func TestRouteGatePassesAnAnswer(t *testing.T) {
	c := newTclock()
	g := &routeGate{lookup: func(netip.Addr) (int32, error) { c.advance(time.Millisecond); return 5, nil }, now: c.now,
		wait: time.Minute, spend: 50 * time.Millisecond}
	if oif, err := g.route(tailnetAddr); oif != 5 || err != nil {
		t.Fatalf("answer %d, %v", oif, err)
	}
	equal(t, "charged", g.spent, time.Millisecond)
	equal(t, "slow", g.slow.Load(), uint64(0))
}

// A lookup that does not come back costs the pump its wait and no more; while it still runs, no
// other lookup starts and each is refused at once; when it returns, lookups start again.
func TestRouteGateBoundsAHangingLookup(t *testing.T) {
	release := make(chan struct{})
	var started atomic.Int32
	g := &routeGate{lookup: func(netip.Addr) (int32, error) {
		if started.Add(1) == 1 {
			<-release
		}
		return 5, nil
	}, now: time.Now, wait: 5 * time.Millisecond, spend: time.Second}
	begin := time.Now()
	if _, err := g.route(tailnetAddr); !errors.Is(err, errRouteSlow) {
		t.Fatalf("a hanging lookup: %v", err)
	}
	if took := time.Since(begin); took > 5*time.Second {
		t.Fatalf("the pump waited %v for a hanging lookup", took)
	}
	for range 3 {
		if _, err := g.route(tailnetAddr); !errors.Is(err, errRouteSlow) {
			t.Fatalf("a lookup while one hangs: %v", err)
		}
	}
	equal(t, "lookups started", started.Load(), int32(1))
	equal(t, "slow", g.slow.Load(), uint64(4))
	close(release)
	waitFor(t, "the hanging lookup to return", func() bool { return g.inflight.running(time.Now()) == 0 })
	if oif, err := g.route(tailnetAddr); oif != 5 || err != nil {
		t.Fatalf("after the hang: %d, %v", oif, err)
	}
}

// Once the second's lookup time is spent every lookup is refused until the next second.
func TestRouteGateSpendsABoundedTimePerSecond(t *testing.T) {
	c := newTclock()
	calls := 0
	g := &routeGate{lookup: func(netip.Addr) (int32, error) { calls++; c.advance(20 * time.Millisecond); return 2, nil },
		now: c.now, wait: time.Minute, spend: 50 * time.Millisecond}
	for range 5 {
		_, _ = g.route(tailnetAddr)
	}
	equal(t, "lookups in the first second", calls, 3) // 0, 20, 40 ms spent before each: the third crosses
	equal(t, "refused", g.slow.Load(), uint64(2))
	c.advance(time.Second)
	if _, err := g.route(tailnetAddr); err != nil || calls != 4 {
		t.Fatalf("a new second: %v after %d calls", err, calls)
	}
}

// A lookup that hangs shows in the status's health facts with how long it has run, as a scan does.
func TestAHangingLookupShowsInTheHealthFacts(t *testing.T) {
	rig := newTunnelRig(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	rig.side.gate.lookup = func(netip.Addr) (int32, error) { <-release; return 5, nil }
	rig.side.gate.wait = 5 * time.Millisecond
	if _, err := rig.side.gate.route(tailnetAddr); !errors.Is(err, errRouteSlow) {
		t.Fatalf("a hanging lookup: %v", err)
	}
	rig.clock.advance(5 * time.Second)
	want := "a route lookup (no other starts until it returns) has been running for 5s"
	if p := rig.side.health(rig.clock.now(), nil, nil); !slices.Contains(p, want) {
		t.Fatalf("health %q lacks %q", p, want)
	}
}
