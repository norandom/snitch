// routes.go: the inner class (requirement 7.4). A flow is Inner when the kernel's routing
// decision for its destination leaves through a tunnel interface, so that a client can show an
// application's connection under that application, marked as going through the tunnel. The
// real readers behind the RouteSources seam are in rtnetlink.go, their messages in rtmsg.go, and
// the link side (Refresh, Facts, the note) in routelinks.go.
//
// What makes an interface a tunnel here is its kind as the kernel reports it in the daemon's
// network namespace: a layer-3 tun device (kind tun with tun type IFF_TUN; tailscaled,
// wireguard-go, openvpn in its default tun mode) or a kernel WireGuard device (kind wireguard).
// A tap device is kind tun too but carries Ethernet frames, as virtual machines' bridged ports
// and openvpn's tap mode do, and is not a tunnel here. Creating a link, or adding a route through
// rtnetlink, in a network namespace needs CAP_NET_ADMIN in the user namespace that owns it, so a
// user may build any of them in a namespace of their own (unshare -rn), which the daemon's
// lookups do not read. In the host's namespace the kernel adds routes too: an IPv6 router
// advertisement received on an interface adds routes through it (accept_ra is on by default
// while forwarding is off; it is on for tailscale0 here), and the process holding a layer-3 tun
// device can write such an advertisement into its device (shown in review in a private
// namespace: 2001:db8:99::/64 and a default route through the tun). Any user can hold a host tun
// device that has no owner or group and a free queue (5.1's limit 6) and so route IPv6 prefixes
// into it. Traffic the host routes into a tun device goes into that device, whoever reads it:
// Inner says where the route leads, not that a tunnel daemon carries the traffic on. Via returns
// the interface, so the daemon can show which device it is.
//
// The route is the kernel's own answer to RTM_GETROUTE for the destination, with no mark, no
// source and no output interface given, which runs the policy rules (ip rule) as an unmarked
// socket of the daemon's user would: Tailscale's table 52 and wg-quick's fwmark rules included.
// It is not the answer for a socket that sets a mark, binds to a device or a source address, or
// whose user a uidrange rule selects; tailscaled marks its own sockets, which is one reason a
// carrier's flow is never Inner (ClassifyRoute).
//
// Fail-safe implications: none on kernel egress, and the class reaches no verdict (7.7). Doubt
// answers not inner: no tunnel interface known, a failed or malformed lookup, an output interface
// that is not a known tunnel, a lookup over the budget, a link-local, multicast or limited
// broadcast destination (routable), an invalid address, a nil Routes and a nil State.
package tunnel

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/norandom/snitch/internal/contract"
)

// Inner is an application's flow whose route leaves through a tunnel interface (7.4).
const Inner Class = "inner"

const (
	routeTTL   = 30 * time.Second // the design's age of a cached lookup
	maxRoutes  = 2048             // cached destinations
	lookupRate = 64               // lookups per second on misses, and the burst
)

// RouteSources are the seams of the route side; tests pass fakes. Route is LookupRoute (the
// output interface's index for a destination), Links is ReadLinks, Changed is the function
// RouteChanges returns (true when routes, rules or links may have changed since its last call;
// nil when no watcher could be opened), Now the clock.
type RouteSources struct {
	Route   func(netip.Addr) (int32, error)
	Links   func() ([]Link, error)
	Changed func() bool
	Now     func() time.Time
}

type routeEntry struct {
	oif int32 // 0 for a lookup that failed: no interface has index 0
	at  time.Time
}

// Routes answers whether a destination's route leaves through a tunnel interface. Its cache is
// keyed by the destination address, the narrowest prefix: a wider key is not sound, because the
// prefix the kernel matched can contain a more specific route or a throw route, and a rule
// earlier in the policy can catch part of it (observed: with an exit node, 100.64.0.1 matches
// Tailscale's 0.0.0.0/0 in table 52 while 192.168.2.1 is thrown back to the main table).
type Routes struct {
	src    RouteSources
	links  atomic.Pointer[links]
	mu     sync.Mutex // guards what follows; held across one lookup on a miss
	cache  map[netip.Addr]routeEntry
	tokens float64
	refill time.Time
	over   uint64
	ttl    time.Duration
	limit  int
	rate   float64
}

// NewRoutes makes the route side with no tunnel interface known until the first Refresh.
func NewRoutes(src RouteSources) *Routes {
	contract.Require(src.Route != nil && src.Links != nil && src.Now != nil, "tunnel.NewRoutes: incomplete sources")
	r := &Routes{src: src, cache: map[netip.Addr]routeEntry{}, refill: src.Now(),
		ttl: routeTTL, limit: maxRoutes, rate: lookupRate, tokens: lookupRate}
	r.links.Store(&links{facts: RouteFacts{Problems: r.watchProblems()}})
	return r
}

// Via is the tunnel interface a destination's route leaves through, if it is one. A v4-mapped
// address is looked up as IPv4, which is how the kernel routes a v4-mapped destination of an
// IPv6 socket. With no tunnel interface known there is no lookup at all.
func (r *Routes) Via(a netip.Addr) (string, bool) {
	if r == nil {
		return "", false
	}
	a = a.Unmap().WithZone("")
	known := r.links.Load()
	if !routable(a) || len(known.byIndex) == 0 {
		return "", false
	}
	oif, ok := r.oif(a, known)
	if !ok {
		return "", false
	}
	name, ok := known.byIndex[oif]
	return name, ok
}

// routable reports whether a lookup can answer for a. Link-local and multicast destinations of
// both families and the IPv4 limited broadcast are left out: their sender usually picks the
// interface (a v6 scope, IP_MULTICAST_IF, SO_BINDTODEVICE, as mDNS responders do), which a lookup
// without it does not see, and a router does not forward link-local destinations (RFC 3927 for
// 169.254/16), so such a packet does not leave the tunnel's far end. Observed with an exit
// node set: fe80::1, 224.0.0.251, 239.255.255.250, 255.255.255.255 and 169.254.169.254 all
// answer tailscale0 here.
// The BPF program counts link-local addresses as the local network (fail-safe 2).
func routable(a netip.Addr) bool {
	if !a.IsValid() || a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsMulticast() {
		return false
	}
	return a != limitedBroadcast
}

// limitedBroadcast is 255.255.255.255.
var limitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// oif is the output interface of a's route, from the cache or one lookup. A change the watcher
// reports empties the cache first. Without a watcher an entry that names a tunnel interface is
// not served, so an entry made stale by an unseen change answers not inner.
func (r *Routes) oif(a netip.Addr, known *links) (int32, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.src.Now()
	if r.src.Changed != nil && r.src.Changed() {
		clear(r.cache)
	}
	if oif, ok := r.cached(a, now, known); ok {
		return oif, true
	}
	if !r.take(now) {
		return 0, false
	}
	oif, err := r.src.Route(a)
	if err != nil || oif <= 0 {
		oif = 0
	}
	r.store(a, oif, now)
	return oif, oif != 0
}

// cached is a's entry when it may be served: younger than the age limit, not from a clock that
// has since gone back, and, without a watcher, not naming a tunnel interface.
func (r *Routes) cached(a netip.Addr, now time.Time, known *links) (int32, bool) {
	e, ok := r.cache[a]
	if !ok || now.Before(e.at) || now.Sub(e.at) >= r.ttl {
		return 0, false
	}
	if _, tunnel := known.byIndex[e.oif]; tunnel && r.src.Changed == nil {
		return 0, false
	}
	return e.oif, true
}

// take spends one lookup from the budget, a bucket of rate tokens refilled at rate per second.
// A clock that goes back refills nothing.
func (r *Routes) take(now time.Time) bool {
	if now.After(r.refill) {
		r.tokens = min(r.rate, r.tokens+now.Sub(r.refill).Seconds()*r.rate)
		r.refill = now
	}
	if r.tokens < 1 {
		r.over++
		return false
	}
	r.tokens--
	return true
}

// store keeps an answer. A full cache first loses its expired entries, then, if still full, all
// of them. Every stored entry spent a token, and the budget gives at most rate*ttl+rate tokens in
// any span of ttl (1984 with the defaults, below the limit), so with the defaults the second step
// is a guard the arithmetic does not reach; TestCacheBound reaches it with a smaller limit.
func (r *Routes) store(a netip.Addr, oif int32, now time.Time) {
	if len(r.cache) >= r.limit {
		for k, e := range r.cache {
			if now.Before(e.at) || now.Sub(e.at) >= r.ttl {
				delete(r.cache, k)
			}
		}
	}
	if len(r.cache) >= r.limit {
		clear(r.cache)
	}
	r.cache[a] = routeEntry{oif: oif, at: now}
}

// ClassifyRoute is Classify with the inner class. Transport comes first. A flow of a program that
// is a carrier for its pid is never Inner: tailscaled, and wireguard-go under wg-quick, send their
// own traffic past their tunnel by a socket mark, which the unmarked lookup does not see
// (observed: with an exit node set, the unmarked lookup for 1.1.1.1 answers tailscale0 and the
// lookup with tailscaled's mark 0x80000 answers wlp5s0), so a carrier's DERP, STUN or control
// plane would otherwise show as inner. A carrier's flow that does enter a tunnel (one tunnel
// inside another) is then Ordinary, the safe side. Any other flow whose route leaves through a
// tunnel interface is Inner, a local-network destination included when its route does (a subnet
// router). A nil State answers Ordinary: until a scan, the carriers are not known.
func (s *State) ClassifyRoute(f Flow, r *Routes) Class {
	if c := s.Classify(f); c != Ordinary || s == nil {
		return c
	}
	if c := s.carriers[f.Exe]; c != nil && (c.listed || c.holders[f.Pid]) {
		return Ordinary
	}
	if _, ok := r.Via(f.Addr); ok {
		return Inner
	}
	return Ordinary
}
