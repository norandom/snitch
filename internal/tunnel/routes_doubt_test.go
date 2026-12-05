package tunnel

import (
	"errors"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

// TestDoubtIsNotInner is the fail-safe property of the route side: whatever goes wrong, a flow is
// not inner.
func TestDoubtIsNotInner(t *testing.T) {
	f := newFake()
	r := routesOf(f, true, hostLinks)
	broken := netip.MustParseAddr("100.64.0.9")
	f.fail[broken] = errors.New("malformed reply")
	f.oif[netip.MustParseAddr("100.64.0.10")] = -4
	f.oif[netip.MustParseAddr("100.64.0.11")] = 99 // an interface the link read does not know
	for _, a := range []string{"224.0.0.251", "239.255.255.250", "255.255.255.255", "169.254.169.254"} {
		f.oif[netip.MustParseAddr(a)] = idxTs // as this host answers with an exit node set
	}
	for _, a := range []string{"100.64.0.9", "100.64.0.10", "100.64.0.11"} {
		if name, ok := r.Via(netip.MustParseAddr(a)); ok {
			t.Errorf("Via(%s) = %q: a failed or unknown answer is inner", a, name)
		}
	}
	r.Via(broken)
	if len(f.asked) != 3 {
		t.Errorf("asked %v: a failed lookup is remembered like any answer", f.asked)
	}
	before := len(f.asked)
	for _, a := range []netip.Addr{{}, netip.IPv4Unspecified(), netip.IPv6Unspecified(),
		netip.MustParseAddr("fe80::1"), netip.MustParseAddr("fe80::1%tailscale0"), netip.MustParseAddr("ff02::1"),
		netip.MustParseAddr("224.0.0.251"), netip.MustParseAddr("239.255.255.250"),
		netip.MustParseAddr("255.255.255.255"), netip.MustParseAddr("169.254.169.254"),
		netip.MustParseAddr("::ffff:224.0.0.251")} {
		if name, ok := r.Via(a); ok {
			t.Errorf("Via(%v) = %q, want not inner", a, name)
		}
	}
	if len(f.asked) != before {
		t.Errorf("asked %v: an address without a routable answer was looked up", f.asked[before:])
	}
	if _, ok := (*Routes)(nil).Via(netip.MustParseAddr("1.1.1.1")); ok {
		t.Error("a nil Routes answered inner")
	}
}

// TestNoTunnelNoLookup: before a link read, and on a host without a tunnel interface, a
// destination costs no lookup.
func TestNoTunnelNoLookup(t *testing.T) {
	f := newFake()
	src := RouteSources{Route: f.route, Links: func() ([]Link, error) { return nil, nil }, Now: func() time.Time { return f.now }}
	r := NewRoutes(src)
	r.Via(netip.MustParseAddr("1.1.1.1"))
	r.Refresh()
	r.Via(netip.MustParseAddr("1.1.1.1"))
	if len(f.asked) != 0 {
		t.Errorf("asked %v without a tunnel interface", f.asked)
	}
}

// TestInvalidLinksAreIgnored: a link with no index, a name the kernel would refuse or one with
// an escape, a tap or an unknown kind is no tunnel interface.
func TestInvalidLinksAreIgnored(t *testing.T) {
	f := newFake()
	f.oif[netip.MustParseAddr("10.0.0.1")] = 30
	f.oif[netip.MustParseAddr("10.0.0.2")] = 31
	f.oif[netip.MustParseAddr("10.0.0.3")] = 32
	f.oif[netip.MustParseAddr("10.0.0.4")] = 33
	links := append([]Link{{Index: 0, Name: "tun0", Kind: KindTun}, {Index: 30, Name: "a/b", Kind: KindTun},
		{Index: 31, Name: "t\x1b[2J", Kind: KindTun}, {Index: 32, Name: "tap0", Kind: "tap"}, {Index: 33, Name: "x0", Kind: ""}}, hostLinks...)
	r := routesOf(f, true, links)
	for _, a := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"} {
		if name, ok := r.Via(netip.MustParseAddr(a)); ok {
			t.Errorf("Via(%s) = %q through an invalid link", a, name)
		}
	}
	var many []Link
	for i := range maxLinks + 1 {
		many = append(many, Link{Index: int32(100 + i), Name: "tun" + string(rune('a'+i%26)) + string(rune('a'+i/26)), Kind: KindTun})
	}
	got := routesOf(f, true, many).Facts()
	if len(got.Tunnels) != maxLinks || len(got.Problems) != 1 {
		t.Errorf("%d links read: %d kept, problems %q; want %d and one problem", maxLinks+1, len(got.Tunnels), got.Problems, maxLinks)
	}
}

// TestLookupBudget: misses beyond the budget answer not inner without a lookup and are counted;
// the budget refills with time, and not when the clock goes back.
func TestLookupBudget(t *testing.T) {
	f := newFake()
	r := routesOf(f, true, hostLinks)
	addr := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}) }
	for i := range lookupRate {
		f.oif[addr(i)] = idxTs
		if _, ok := r.Via(addr(i)); !ok {
			t.Fatalf("lookup %d within the budget is not inner", i)
		}
	}
	f.oif[addr(lookupRate)] = idxTs
	if _, ok := r.Via(addr(lookupRate)); ok || len(f.asked) != lookupRate || r.Facts().OverBudget != 1 {
		t.Fatalf("over budget: inner %v, %d lookups, %d counted; want not inner, %d, 1", ok, len(f.asked), r.Facts().OverBudget, lookupRate)
	}
	f.now = f.now.Add(-time.Hour)
	if _, ok := r.Via(addr(lookupRate)); ok {
		t.Error("a clock that went back refilled the budget")
	}
	f.now = f.now.Add(time.Hour + time.Second/lookupRate)
	if _, ok := r.Via(addr(lookupRate)); !ok {
		t.Error("the budget did not refill with time")
	}
	if got := r.Facts().OverBudget; got != 2 {
		t.Errorf("over budget %d, want 2", got)
	}
}

// TestCacheBound: a full cache drops its expired entries first, and all of them when none has
// expired; an entry from a clock that went back is not served.
func TestCacheBound(t *testing.T) {
	f := newFake()
	r := routesOf(f, true, hostLinks)
	r.limit, r.rate, r.tokens = 4, 1e6, 1e6
	addr := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}) }
	for i := range 4 {
		r.Via(addr(i))
	}
	f.now = f.now.Add(routeTTL)
	r.Via(addr(4))
	if len(r.cache) != 1 {
		t.Fatalf("after expiry the full cache holds %d entries, want the new one", len(r.cache))
	}
	for i := 5; i < 8; i++ {
		r.Via(addr(i))
	}
	r.Via(addr(9))
	if len(r.cache) != 1 {
		t.Fatalf("a cache full of fresh entries holds %d after one more, want 1", len(r.cache))
	}
	f.now = f.now.Add(-time.Second)
	n := len(f.asked)
	r.Via(addr(8))
	if len(f.asked) != n+1 {
		t.Error("an entry from the future was served")
	}
}

// TestSweepKeepsFreshEntries: a full cache loses only its expired entries when some are expired.
func TestSweepKeepsFreshEntries(t *testing.T) {
	f := newFake()
	r := routesOf(f, true, hostLinks)
	r.limit, r.rate, r.tokens = 4, 1e6, 1e6
	addr := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}) }
	r.Via(addr(0))
	r.Via(addr(1))
	f.now = f.now.Add(routeTTL / 2)
	r.Via(addr(2))
	r.Via(addr(3))
	f.now = f.now.Add(routeTTL / 2)
	r.Via(addr(4))
	if len(r.cache) != 3 {
		t.Fatalf("the full cache holds %d entries after the sweep, want the two fresh ones and the new one", len(r.cache))
	}
	n := len(f.asked)
	r.Via(addr(2))
	if len(f.asked) != n {
		t.Error("a fresh entry was dropped by the sweep")
	}
}

// TestRefreshBesideVia: the daemon refreshes the links off the event pump while the pump asks,
// and the status reads the facts; the race detector checks the sharing of the link snapshot and
// of the over-budget count. The sides run free; Gosched only offers the processor, so that with
// one processor the two goroutines interleave instead of running one after the other.
func TestRefreshBesideVia(t *testing.T) {
	f := newFake()
	r := routesOf(f, true, hostLinks)
	peer := netip.MustParseAddr("100.64.243.83")
	r.Via(peer)
	for i := range lookupRate {
		r.Via(netip.AddrFrom4([4]byte{198, 18, 255, byte(i)}))
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 500 {
			r.Refresh()
			runtime.Gosched()
			_ = r.Facts()
		}
	}()
	for i := 0; ; i++ {
		if _, ok := r.Via(peer); !ok {
			t.Fatal("a refresh of the same links made a tunnel destination not inner")
		}
		r.Via(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})) // over the budget: counted
		_ = r.Facts()
		runtime.Gosched()
		select {
		case <-done:
			if r.Facts().OverBudget == 0 {
				t.Error("no lookup was counted over the budget")
			}
			return
		default:
		}
	}
}
