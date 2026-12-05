// tunnelroute.go: what the event pump may spend on route lookups (desktop-split 5.3). The inner
// class needs the kernel's route for an event's destination; internal/tunnel caches answers per
// address and limits misses to 64 a second, and a miss is one RTM_GETROUTE round trip: about
// 20 us, 0.3 ms at worst of 2000 in the 5.2 review. The lookup waits 100 ms for a reply that does
// not come (up to 300 ms when signals interrupt the wait), and a send or socket call that blocks
// has no bound at all, so 64 lost replies a second would hold the pump for 6.4 s of every second
// and the kernel's ring would fill and lose events. routeGate bounds that on the pump: one lookup
// waits at most routeWait, the pump spends at most routeSpend of lookup time in a one-second
// window (plus the one lookup that crosses it), and while a lookup that outlived its wait is
// still running no other starts, so a lookup that never returns holds one goroutine, not the
// pump. A lookup the gate cuts short or refuses is an error,
// which the route side answers as not inner and keeps for its cache's 30 s (a lookup over the
// route side's own budget never reaches the gate and is not kept).
//
// changeFan shares the one route watcher between the cache, which the pump empties on a change,
// and the interface read, which the tunnel job starts on a change: each side sees every change.
//
// Fail-safe implications: none on kernel egress; the gate only shortens or refuses lookups that
// read, and every refusal is the ordinary class.
package main

import (
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/norandom/snitch/internal/tunnel"
)

const (
	routeWait  = 20 * time.Millisecond // one lookup: about 60 times the worst the 5.2 review measured
	routeSpend = 50 * time.Millisecond // lookup time the pump may spend in one second
)

// errRouteSlow is a lookup the gate cut short or refused.
var errRouteSlow = errors.New("route lookup cut short: slow, still running, or the second's lookup time is spent")

// routeGate bounds the route lookups of the pump; lookup is tunnel.LookupRoute in the daemon.
type routeGate struct {
	lookup      func(netip.Addr) (int32, error)
	now         func() time.Time
	wait, spend time.Duration
	inflight    flight        // the running lookup's goroutine and its start
	slow        atomic.Uint64 // lookups cut short or refused since start
	mu          sync.Mutex    // guards window and spent
	window      time.Time
	spent       time.Duration
}

type routeAnswer struct {
	oif int32
	err error
}

// route is the gate's RouteSources.Route: the lookup in a goroutine, waited for at most wait.
func (g *routeGate) route(a netip.Addr) (int32, error) {
	start := g.now()
	done := make(chan routeAnswer, 1)
	if !g.admit(start) || !g.inflight.start(start, func() {
		oif, err := g.lookup(a)
		done <- routeAnswer{oif, err}
	}) {
		g.slow.Add(1)
		return 0, errRouteSlow
	}
	timer := time.NewTimer(g.wait)
	defer timer.Stop()
	select {
	case r := <-done:
		g.charge(g.now().Sub(start))
		return r.oif, r.err
	case <-timer.C:
		g.charge(g.wait)
		g.slow.Add(1)
		return 0, errRouteSlow
	}
}

// admit reports whether the current second has lookup time left; a new second starts afresh.
func (g *routeGate) admit(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if d := now.Sub(g.window); d >= time.Second || d < 0 {
		g.window, g.spent = now, 0
	}
	return g.spent < g.spend
}

func (g *routeGate) charge(d time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.spent += max(d, 0)
}

// changeFan hands each change the watcher reports to both of its readers.
type changeFan struct {
	real         func() bool // the watcher's changed; nil without a watcher
	cache, links atomic.Bool // a change one reader saw that the other has not taken yet
}

// forRoutes is the route side's Changed (the pump, on a lookup).
func (c *changeFan) forRoutes() bool {
	seen := c.real()
	if seen {
		c.links.Store(true)
	}
	return c.cache.Swap(false) || seen
}

// forLinks is the tunnel job's: whether to read the interfaces now. Without a watcher, never.
func (c *changeFan) forLinks() bool {
	if c.real == nil {
		return false
	}
	seen := c.real()
	if seen {
		c.cache.Store(true)
	}
	return c.links.Swap(false) || seen
}

// tunnelDeps are the seams of a tunnel side; tests pass fakes.
type tunnelDeps struct {
	src     tunnel.Sources
	perScan func(tunnel.Sources) (tunnel.Sources, func()) // nil: every scan uses src as it is
	route   func(netip.Addr) (int32, error)
	links   func() ([]tunnel.Link, error)
	changed func() bool // nil without a watcher
	close   func()
	list    func() tunnel.List
	stamp   func() opStamp
	holders func() string
	now     func() time.Time
}

// buildTunnels wires a side: the gate in front of the lookups, the fan behind the watcher.
func buildTunnels(d tunnelDeps) *tunnelSide {
	gate := &routeGate{lookup: d.route, now: d.now, wait: routeWait, spend: routeSpend}
	fan := &changeFan{real: d.changed}
	rs := tunnel.RouteSources{Route: gate.route, Links: d.links, Now: d.now}
	if d.changed != nil {
		rs.Changed = fan.forRoutes
	}
	return &tunnelSide{routes: tunnel.NewRoutes(rs), gate: gate, fan: fan, src: d.src, perScan: d.perScan, list: d.list, stamp: d.stamp,
		holders: d.holders, now: d.now, close: d.close}
}
