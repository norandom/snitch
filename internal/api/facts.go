// facts.go: the optional facts the desktop-split spec adds to the wire (design "API
// additions"). Each is absent on a daemon or a row that has nothing to say, so an older
// client reads the line as before and a newer client reads an absent fact as not reported.
// The origins of a row (Entry.Origin) are the first; the process trace (TraceStep, on an event
// and on a row) and the facts of the later increments join them here. Nothing here decides or
// writes anything.

package api

// Origins of a row whose bytes were booked without an event, because the daemon looked the
// socket's owner up instead of seeing it connect (Req 5.3, design "Naming a socket nobody saw
// connect"). A row an event made carries none.
const (
	OriginInbound    = "inbound"    // a connection a peer opened: this host sends the replies
	OriginEarlier    = "earlier"    // a socket that existed before the daemon started
	OriginUnresolved = "unresolved" // no owner was ever found: program "unknown", no path, no address
)

// isOwnerOrigin reports whether origin is one an owner can be bound with.
func isOwnerOrigin(origin string) bool {
	return origin == OriginInbound || origin == OriginEarlier
}

// TraceStep is one ancestor of the connecting process on a trace (Req 6.1, 6.2; design "API
// additions"): the chain of processes that started the connection, nearest first, as the kernel
// recorded it at the moment of the decision. Pid is the ancestor's process id in the daemon's
// own pid namespace, the host's. The kernel records the ancestor with the identity of its
// executable (inode and device), and the daemon names it by that identity: Program is the
// configured name of a program the rules file maps the executable to; Path is the executable's
// path as the daemon remembers it for the identity, read from /proc when the daemon first
// meets the executable while the ancestor lives. That one read is by the pid and is not
// compared with the identity, so after a pid reuse or an exec Path can name another
// executable for a step, while Program is by the identity. A step nobody could name is its pid
// alone: the trace informs (6.5) and nothing in it is invented.
type TraceStep struct {
	Pid     int    `json:"pid"`
	Program string `json:"program,omitempty"`
	Path    string `json:"path,omitempty"`
}

// The tunnel classes on an event and a row (Req 7.1, 7.4). An ordinary flow carries none.
const (
	TunnelTransport = "transport" // a tunnel carrier's encapsulated traffic to its peer
	TunnelInner     = "inner"     // a flow whose route leaves through a tunnel interface
)

// TunnelStatus is what the daemon knows about tunnels (Req 7.1, 7.3). Carriers, Held and
// Scanned are of the process scan the classification uses; Partial and Problems are the newest
// scan's and the route side's observations: a problem that names a running program comes and
// goes with that program. Every string is cleaned for display and the lists are bounded.
type TunnelStatus struct {
	Carriers   []string `json:"carriers"`             // executables recognised as tunnel carriers
	Held       []string `json:"held"`                 // the tun interfaces those carriers hold
	Interfaces []string `json:"interfaces"`           // tunnel interfaces: a flow routed into one is inner
	WireGuard  []string `json:"wireguard,omitempty"`  // those interfaces that are kernel WireGuard
	Note       string   `json:"note,omitempty"`       // what snitch cannot see of kernel WireGuard
	Holders    string   `json:"holders"`              // "capabilities present", or why no tun holder is recognised
	Scanned    string   `json:"scanned"`              // RFC 3339 start of the scan in use; "" for none
	Partial    bool     `json:"partial,omitempty"`    // the newest scan stopped early
	OverBudget uint64   `json:"overBudget,omitempty"` // route lookups over the budget since start: not inner
	Slow       uint64   `json:"slow,omitempty"`       // route lookups the pump cut short or refused: not inner
	Problems   []string `json:"problems,omitempty"`
}
