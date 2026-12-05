package tunnel

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/contract"
	"github.com/norandom/snitch/internal/contract/contracttest"
)

// Interface indexes of the injected route source.
const (
	idxLo, idxWlan, idxTs, idxWg, idxTap = 1, 2, 4, 9, 12
)

// fakeRoutes is the injected route source. Its answers are modelled on this host's routes as an
// unprivileged `ip route get` showed them on 2026-12-05 (Tailscale with an exit node: table 52
// holds the peers' /32s, 100.100.100.100, fd7a:115c:a1e0::/48 and a default route into
// tailscale0, and throws the LAN back to the main table), plus a kernel WireGuard wg0 and a tap
// device, which this host does not have.
type fakeRoutes struct {
	oif     map[netip.Addr]int32
	fail    map[netip.Addr]error
	asked   []netip.Addr
	now     time.Time
	changes bool
}

func newFake() *fakeRoutes {
	oif := map[string]int32{
		"100.64.243.83": idxTs, "100.100.100.100": idxTs, "1.1.1.1": idxTs, "192.168.2.1": idxWlan,
		"127.0.0.1": idxLo, "fd7a:115c:a1e0::53": idxTs, "2606:4700:4700::1111": idxTs,
		"10.7.0.1": idxWg, "10.8.0.1": idxTap, "fe80::1": idxTs, "ff02::1": idxTs, "192.168.50.7": idxTs,
	}
	f := &fakeRoutes{oif: map[netip.Addr]int32{}, fail: map[netip.Addr]error{}, now: time.Unix(1_800_000_000, 0)}
	for a, i := range oif {
		f.oif[netip.MustParseAddr(a)] = i
	}
	return f
}

func (f *fakeRoutes) route(a netip.Addr) (int32, error) {
	f.asked = append(f.asked, a)
	if err := f.fail[a]; err != nil {
		return 0, err
	}
	return f.oif[a], nil
}

func (f *fakeRoutes) changed() bool {
	c := f.changes
	f.changes = false
	return c
}

var hostLinks = []Link{{Index: idxTs, Name: "tailscale0", Kind: KindTun}, {Index: idxWg, Name: "wg0", Kind: KindWireGuard}}

// routesOf makes the route side over f, read once; watched gives it f's change watcher.
func routesOf(f *fakeRoutes, watched bool, links []Link) *Routes {
	src := RouteSources{Route: f.route, Links: func() ([]Link, error) { return links, nil }, Now: func() time.Time { return f.now }}
	if watched {
		src.Changed = f.changed
	}
	r := NewRoutes(src)
	r.Refresh()
	return r
}

func TestViaShowsInnerAndNotInner(t *testing.T) {
	f := newFake()
	r := routesOf(f, true, hostLinks)
	cases := []struct {
		addr, want string
	}{
		{"100.64.243.83", "tailscale0"}, {"100.100.100.100", "tailscale0"}, {"1.1.1.1", "tailscale0"},
		{"::ffff:100.64.243.83", "tailscale0"}, {"fd7a:115c:a1e0::53", "tailscale0"},
		{"2606:4700:4700::1111", "tailscale0"}, {"10.7.0.1", "wg0"}, {"192.168.50.7", "tailscale0"},
		{"192.168.2.1", ""}, {"127.0.0.1", ""}, {"10.8.0.1", ""}, {"203.0.113.9", ""},
	}
	for _, c := range cases {
		got, ok := r.Via(netip.MustParseAddr(c.addr))
		if got != c.want || ok != (c.want != "") {
			t.Errorf("Via(%s) = %q, %v; want %q", c.addr, got, ok, c.want)
		}
	}
	for _, a := range f.asked {
		if a.Is4In6() || a.Zone() != "" {
			t.Errorf("the route source was asked for %s; a v4-mapped address is asked as IPv4", a)
		}
	}
}

func TestCacheReuse(t *testing.T) {
	f := newFake()
	r := routesOf(f, true, hostLinks)
	peer := netip.MustParseAddr("100.64.243.83")
	for _, a := range []string{"100.64.243.83", "100.64.243.83", "::ffff:100.64.243.83"} {
		if _, ok := r.Via(netip.MustParseAddr(a)); !ok {
			t.Fatalf("Via(%s) is not inner", a)
		}
	}
	lan := netip.MustParseAddr("192.168.2.1")
	r.Via(lan)
	r.Via(lan)
	if want := []netip.Addr{peer, lan}; !slices.Equal(f.asked, want) {
		t.Fatalf("asked %v, want one lookup per destination %v", f.asked, want)
	}
	f.now = f.now.Add(routeTTL - time.Millisecond)
	r.Via(peer)
	if len(f.asked) != 2 {
		t.Fatalf("an entry younger than %v was looked up again: %v", routeTTL, f.asked)
	}
	f.now = f.now.Add(time.Millisecond)
	r.Via(peer)
	if len(f.asked) != 3 {
		t.Fatalf("an entry of age %v was served: %v", routeTTL, f.asked)
	}
	f.changes = true
	r.Via(lan)
	r.Via(lan)
	if len(f.asked) != 4 {
		t.Fatalf("a reported change did not empty the cache once: %v", f.asked)
	}
}

// TestUnwatchedServesNoCachedInner: without a watcher an unseen change could make an entry stale,
// so an entry that names a tunnel is looked up again and only not inner answers are reused.
func TestUnwatchedServesNoCachedInner(t *testing.T) {
	f := newFake()
	r := routesOf(f, false, hostLinks)
	peer, lan := netip.MustParseAddr("100.64.243.83"), netip.MustParseAddr("192.168.2.1")
	for range 3 {
		r.Via(peer)
		r.Via(lan)
	}
	if n := len(f.asked); n != 4 {
		t.Fatalf("asked %v: want the inner destination three times and the other once", f.asked)
	}
	f.oif[peer] = idxWlan // the exit node is switched off: the next answer must say so at once
	if _, ok := r.Via(peer); ok {
		t.Error("an unwatched cache served a stale inner answer")
	}
	if p := r.Facts().Problems; len(p) != 1 || !strings.Contains(p[0], "not watched") {
		t.Errorf("problems %q, want the unwatched note", p)
	}
}

// TestClassifyRoutePrecedence: transport first; a carrier's flow is never inner; an application's
// flow into a tunnel is inner, also to a local-network address routed into it.
func TestClassifyRoutePrecedence(t *testing.T) {
	s := scanFixtures(t, ParseList([]byte("/usr/bin/curl\n")))
	r := routesOf(newFake(), true, hostLinks)
	app := fixture{pid: 777, exeKey: Exe{Ino: 8888, Dev: 1}}
	otherPid := flow(tailscaled, "100.64.243.83", tcp, 22)
	otherPid.Pid = 1
	cases := []classCase{
		{"tailscaled transport to a peer the exit node route covers", flow(tailscaled, "1.1.1.1", udp, 41641), Transport},
		{"tailscaled DERP over TCP into the exit node route", flow(tailscaled, "1.1.1.1", tcp, 443), Ordinary},
		{"tailscaled STUN into the exit node route", flow(tailscaled, "1.1.1.1", udp, 3478), Ordinary},
		{"tailscaled DNS to MagicDNS", flow(tailscaled, "100.100.100.100", udp, 53), Ordinary},
		{"another pid of tailscaled's executable", otherPid, Inner},
		{"a listed carrier's TCP into the tunnel", flow(curl, "100.64.243.83", tcp, 443), Ordinary},
		{"an application to a peer", flow(app, "100.64.243.83", tcp, 22), Inner},
		{"an application through the exit node", flow(app, "1.1.1.1", tcp, 443), Inner},
		{"an application to a subnet router's LAN", flow(app, "192.168.50.7", tcp, 80), Inner},
		{"an application to the LAN", flow(app, "192.168.2.1", tcp, 80), Ordinary},
		{"an application into kernel WireGuard", flow(app, "10.7.0.1", udp, 53), Inner},
		{"an application to loopback", flow(app, "127.0.0.1", tcp, 631), Ordinary},
	}
	for _, c := range cases {
		if got := s.ClassifyRoute(c.f, r); got != c.want {
			t.Errorf("%s: ClassifyRoute = %q, want %q", c.what, got, c.want)
		}
	}
	if got := (*State)(nil).ClassifyRoute(flow(app, "1.1.1.1", tcp, 443), r); got != Ordinary {
		t.Errorf("a nil state classified %q, want ordinary", got)
	}
	if got := s.ClassifyRoute(flow(tailscaled, "1.1.1.1", udp, 41641), nil); got != Transport {
		t.Errorf("without routes the transport is %q", got)
	}
}

func TestContractsOfRoutes(t *testing.T) {
	f := newFake()
	links := func() ([]Link, error) { return nil, nil }
	now := func() time.Time { return f.now }
	contracttest.Panics(t, contract.Precondition, func() { NewRoutes(RouteSources{Links: links, Now: now}) })
	contracttest.Panics(t, contract.Precondition, func() { NewRoutes(RouteSources{Route: f.route, Now: now}) })
	contracttest.Panics(t, contract.Precondition, func() { NewRoutes(RouteSources{Route: f.route, Links: links}) })
}

func TestRouteFactsAndNote(t *testing.T) {
	r := routesOf(newFake(), true, hostLinks)
	got := r.Facts()
	if !slices.Equal(got.Tunnels, []string{"tailscale0", "wg0"}) || !slices.Equal(got.WireGuard, []string{"wg0"}) || len(got.Problems) != 0 {
		t.Fatalf("facts %+v", got)
	}
	for _, want := range []string{"kernel WireGuard (wg0)", "not expected to see, count or decide", "marked inner"} {
		if !strings.Contains(got.Note, want) {
			t.Errorf("note %q lacks %q", got.Note, want)
		}
	}
	got.Tunnels[0] = "x"
	if r.Facts().Tunnels[0] != "tailscale0" {
		t.Error("Facts returned the state's own slice")
	}
	if (*Routes)(nil).Facts().Tunnels != nil {
		t.Error("a nil Routes has facts")
	}
}

func TestNoteNamesAtMostEight(t *testing.T) {
	if n := routesOf(newFake(), true, hostLinks[:1]).Facts().Note; n != "" {
		t.Errorf("a host without kernel WireGuard has the note %q", n)
	}
	var many []Link
	for i := range 10 {
		many = append(many, Link{Index: int32(20 + i), Name: "wg" + string(rune('a'+i)), Kind: KindWireGuard})
	}
	if n := routesOf(newFake(), true, many).Facts().Note; !strings.Contains(n, "wgh and 2 more") || strings.Contains(n, "wgi") {
		t.Errorf("note of ten interfaces %q, want eight named and 2 more", n)
	}
}

func TestLinkReadErrorKnowsNoTunnel(t *testing.T) {
	f := newFake()
	r := routesOf(f, true, hostLinks)
	r.src.Links = func() ([]Link, error) { return nil, errors.New("refused") }
	r.Refresh()
	if _, ok := r.Via(netip.MustParseAddr("100.64.243.83")); ok || len(f.asked) != 0 {
		t.Errorf("after a failed link read: inner %v, lookups %v; want neither", ok, f.asked)
	}
	if p := r.Facts().Problems; len(p) != 1 || p[0] != "interfaces not read: refused" {
		t.Errorf("problems %q", p)
	}
}
