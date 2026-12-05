// Package api is the daemon's local JSON-lines API: wire types, codec, roles, the per-client
// queue and (server.go) the dispatcher. It never touches BPF; the daemon converts kernel events
// into Event. Fail-safe note: nothing here can block the decision path; a client that stops
// reading loses messages (Client) and is closed, the kernel never waits for it.
package api

import "time"

// Limits of the protocol (design "Server and Client queue").
const (
	LineLimit = 64 << 10 // longest request line in bytes, inclusive
	// ReplyLimit bounds a daemon line as a client reads it: a snapshot of a full table
	// (DefaultMax entries, each with a path up to PATH_MAX and a name) is one line far over
	// LineLimit, and a client reading replies at LineLimit dropped it and reported the daemon
	// as not answering.
	ReplyLimit    = 32 << 20
	Backlog       = 1024            // queued messages per client before drops
	WriteDeadline = 5 * time.Second // a write slower than this closes the client
	SummaryEvery  = 2 * time.Second // summary cadence for subscribers
	MaxClients    = 64              // the 65th connection is refused
)

// Envelope: every line has type; requests carry id > 0, replies echo it, unsolicited use 0.

// Request is a client line. Fields past Id are per type (design "Wire types", request list).
type Request struct {
	Type     string `json:"type"`
	Id       int    `json:"id"`
	Window   string `json:"window,omitempty"`   // snapshot
	Events   bool   `json:"events,omitempty"`   // subscribe (default true)
	Local    bool   `json:"local,omitempty"`    // subscribe (default false)
	Summary  bool   `json:"summary,omitempty"`  // subscribe (default true)
	Duration string `json:"duration,omitempty"` // trial
	Extend   bool   `json:"extend,omitempty"`   // trial
	Yes      bool   `json:"yes,omitempty"`      // trial: start even with zero effective rules (the CLI's -y)
	Program  string `json:"program,omitempty"`  // rule.add, rule.remove
	Path     string `json:"path,omitempty"`     // rule.add
	To       string `json:"to,omitempty"`       // rule.add, rule.remove
	Proto    string `json:"proto,omitempty"`    // rule.add, rule.remove
	Port     int    `json:"port,omitempty"`     // rule.add, rule.remove
	Verdict  string `json:"verdict,omitempty"`  // rule.add
	Note     string `json:"note,omitempty"`     // rule.add
}

// Reply answers one request ("reply"); the payload fields are set per request type.
type Reply struct {
	Type     string        `json:"type"`
	Id       int           `json:"id"`
	Ok       bool          `json:"ok"`
	Text     string        `json:"text,omitempty"`
	Status   *Status       `json:"status,omitempty"`
	Rules    []RuleView    `json:"rules,omitempty"`
	Programs []ProgramView `json:"programs,omitempty"`
	Learned  []Observation `json:"learned,omitempty"`
	Learning bool          `json:"learning,omitempty"`
	Entries  []Entry       `json:"entries,omitempty"`
	Window   string        `json:"window,omitempty"`
}

// Error answers a bad or refused request ("error"); Id is 0 when the line did not parse.
type Error struct {
	Type  string `json:"type"`
	Id    int    `json:"id"`
	Error string `json:"error"`
}

// Dropped precedes the next message a client receives after drops ("dropped", id 0). Messages
// are marshalled once and shared between clients, so the count travels as its own line
// instead of a field patched into shared bytes.
type Dropped struct {
	Type  string `json:"type"`
	Id    int    `json:"id"`
	Count int    `json:"count"`
}

// Event is one kernel decision ("event", id 0). Time marshals as RFC 3339 and lets the server
// require a non-zero time. Name is the name through which a compiled rule matched,
// otherwise the most recently learned name; it is absent when unknown.
type Event struct {
	Type     string    `json:"type"`
	Id       int       `json:"id"`
	Time     time.Time `json:"time"`
	Program  string    `json:"program"`
	Path     string    `json:"path"`
	Pid      uint32    `json:"pid"`
	Ppid     uint32    `json:"ppid"`
	Comm     string    `json:"comm"`
	Addr     string    `json:"addr"`
	Name     string    `json:"name,omitempty"`
	Port     uint16    `json:"port"`
	Protocol string    `json:"protocol"` // tcp | udp
	Verdict  string    `json:"verdict"`  // allow-local | allow-rule | deny-rule | allow-monitor | deny-default | allow-stale | allow-kill
	Rule     *RuleRef  `json:"rule"`     // null unless a rule decided
	Hook     string    `json:"hook"`     // connect | sendmsg
	Cookie   uint64    `json:"cookie"`
	// Trace is the chain of ancestor processes that started the connection, nearest first
	// (TraceStep, facts.go); TraceCut says the chain goes on above the last step (Req 6.3).
	// Both come last so every field above keeps its name, type, meaning and place in the
	// encoding; an event without a trace sends neither (Req 6.6).
	Trace    []TraceStep `json:"trace,omitempty"`
	TraceCut bool        `json:"traceCut,omitempty"`
	// Tunnel is the event's tunnel class (TunnelTransport or TunnelInner), absent for an
	// ordinary flow; TunnelVia is the tunnel interface an inner flow's route leaves through,
	// sent with every inner mark. The daemon sets both after the kernel's verdict; no rule or
	// verdict reads them (Req 7.7). They follow the trace.
	Tunnel    string `json:"tunnel,omitempty"`
	TunnelVia string `json:"tunnelVia,omitempty"`
	// Exe is the identity of the executable as the kernel put it on the event (its filesystem's
	// device and its inode), sent for a program outside the rules file; a configured program's
	// event and an event of a task without an executable carry none. Compare it as an opaque
	// string: two files of one ordinary filesystem that exist at one time differ in it, while
	// files of two subvolumes of one btrfs, two files of an overlayfs over several filesystems
	// without xino, and a file and a deleted one whose inode number it got can share it
	// (examples/api.md, event). The table keys such a program's rows by it; no rule or verdict
	// reads it (Req 7.7). It closes the event.
	Exe string `json:"exe,omitempty"`
}

// The tunnel classes on an event and a row (Req 7.1, 7.4). An ordinary flow carries none.
const (
	TunnelTransport = "transport" // a tunnel carrier's encapsulated traffic to its peer
	TunnelInner     = "inner"     // a flow whose route leaves through a tunnel interface
)

// RuleRef names the rule behind a verdict.
type RuleRef struct {
	Id     int    `json:"id"`
	Note   string `json:"note"`
	Source string `json:"source"`
}

// Entry is one row of the connection table, in Summary and snapshot replies.
// Name is the name through which a compiled rule matched, otherwise the most
// recently learned name; it is absent when unknown.
type Entry struct {
	Program     string  `json:"program"`
	Path        string  `json:"path"`
	Addr        string  `json:"addr"`
	Name        string  `json:"name,omitempty"`
	Port        uint16  `json:"port"`
	Protocol    string  `json:"protocol"`
	AllowCount  uint64  `json:"allowCount"`
	DenyCount   uint64  `json:"denyCount"`
	FirstSeen   string  `json:"firstSeen"`
	LastSeen    string  `json:"lastSeen"`
	LastAllowed string  `json:"lastAllowed"`
	LastBlocked string  `json:"lastBlocked"`
	BytesSent   uint64  `json:"bytesSent"`
	Rate        float64 `json:"rate"` // bytes per second over the last 10 s
	Verdict     string  `json:"verdict"`
	// Origin marks a row whose bytes were booked without an event (facts.go): inbound, earlier
	// or unresolved. Comm is the process name of the row's most recent event that carries one.
	// Both come last so every field above keeps its name, type, meaning and place in the
	// encoding; a row that needs neither sends neither.
	Origin string `json:"origin,omitempty"`
	Comm   string `json:"comm,omitempty"`
	// Trace and TraceCut are the trace of the row's most recent event that carries one, as
	// that event carried it (Req 6.4).
	Trace    []TraceStep `json:"trace,omitempty"`
	TraceCut bool        `json:"traceCut,omitempty"`
	// Tunnel and TunnelVia are the class of the row's most recent event, as that event carried
	// it, an ordinary one included: a row has the class its last event had, so all of the row's
	// bytes count under it. A row no event made carries none.
	Tunnel    string `json:"tunnel,omitempty"`
	TunnelVia string `json:"tunnelVia,omitempty"`
	// Exe is the executable identity of the row (Event.Exe; for a row with an origin, the
	// owner's as the kernel reported it): one row holds one identity's events and bytes, so two
	// executables of two identities that report the same path to the same destination are two
	// rows, told apart by this. It closes the row.
	Exe string `json:"exe,omitempty"`
}

// Summary carries the entries changed since the last one ("summary", id 0).
type Summary struct {
	Type    string  `json:"type"`
	Id      int     `json:"id"`
	Since   string  `json:"since"`
	Entries []Entry `json:"entries"`
	Dropped int     `json:"dropped,omitempty"`
}

// State announces a mode, trial or rules change ("state", id 0).
type State struct {
	Type         string `json:"type"`
	Id           int    `json:"id"`
	Mode         string `json:"mode"`
	Trial        string `json:"trial"`
	Kept         bool   `json:"kept"`
	RulesChanged bool   `json:"rulesChanged"`
	Reason       string `json:"reason"`
}

// Status is the daemon's facts, the payload of a status reply.
type Status struct {
	Running    bool         `json:"running"`
	Pid        int          `json:"pid"`
	Version    string       `json:"version"`
	Mode       string       `json:"mode"`
	Source     string       `json:"source"`
	Trial      string       `json:"trial"`
	Kept       bool         `json:"kept"`
	Kill       bool         `json:"kill"`
	Learning   bool         `json:"learning"`
	Rules      RulesSummary `json:"rules"`
	RulesError string       `json:"rulesError"`
	Clients    int          `json:"clients"`
	Dropped    int          `json:"dropped"`
	Entries    int          `json:"entries"`
	Evictions  int          `json:"evictions"`
	Started    string       `json:"started"`
	Counting   bool         `json:"counting"`
	// DNS is absent only on daemons older than this version; an off tap has On false and a reason.
	DNS *DNSStatus `json:"dns,omitempty"`
	// Counters is absent only on daemons older than this version; it comes last so every
	// field above keeps its name, type, meaning and place in the encoding.
	Counters *CountersStatus `json:"counters,omitempty"`
	// Hook is absent on daemons older than this version (nil means not reported); it comes
	// after Counters so every field above keeps its name, type, meaning and place.
	Hook *HookStatus `json:"hook,omitempty"`
	// Tunnels is absent on daemons older than this version and on a daemon without the tunnel
	// classification; it comes after Hook so every field above keeps its place.
	Tunnels *TunnelStatus `json:"tunnels,omitempty"`
	// Identity is the daemon's identity warning (identity-subvolume); absent when there is none
	// and on older daemons. It comes last so every field above keeps its place.
	Identity *IdentityStatus `json:"identity,omitempty"`
}

// IdentityStatus carries the identity warning's lines as the daemon logs them, each cleaned
// for display: one per program and exposed filesystem (ten at most, then a count), then the
// advice; or one note when the check could not finish.
type IdentityStatus struct {
	Lines []string `json:"lines"`
}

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

// Hook states reported in HookStatus.State.
const (
	HookActive   = "active"
	HookInactive = "inactive"
	HookUnknown  = "unknown"
)

// HookStatus reports whether the kernel's active LSM list includes bpf so the daemon's
// hooks will be called. Pending and Unsupported apply when State is HookInactive.
type HookStatus struct {
	State       string `json:"state"`
	Pending     bool   `json:"pending,omitempty"`
	Unsupported bool   `json:"unsupported,omitempty"`
	Reason      string `json:"reason"`
}

// CountersStatus is the kernel programs' own counters, one section per program. Every value
// is a total since the programs were loaded. A non-zero contract counter means a runtime
// contract of the C was violated: a defect to report, not a tuning signal. Owners is last and
// is absent on a daemon without owner lookups (byte counting off), so the fields above keep
// their place.
type CountersStatus struct {
	Egress ProgramCounters `json:"egress"`
	DNS    ProgramCounters `json:"dns"`
	// Owners reports the socket-owner iterator (desktop-split 5.4): available with the
	// daemon's own counts (runs of the lookup, cookies bound to an owner), or unavailable
	// with the reason it could not be loaded. The misses it counted are the egress counter
	// owner_miss, in place of the kernel's reserved slot.
	Owners *ProgramCounters `json:"owners,omitempty"`
}

// ProgramCounters is one program's section. Available false with a Reason (and no maps)
// means the counters could not be read: never zeros in place of unavailable. An available
// section always carries every contract key, zero included (omitempty drops only a nil or
// empty map); Counters holds the program's own counters (egress: decisions, addr_unreadable,
// no_exe, event_lost, owner_miss; owners: runs, bound) and is absent for a program that has
// none beyond the contracts.
type ProgramCounters struct {
	Available bool              `json:"available"`
	Reason    string            `json:"reason,omitempty"`
	Counters  map[string]uint64 `json:"counters,omitempty"`
	Contracts map[string]uint64 `json:"contracts,omitempty"`
}
