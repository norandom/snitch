// tunnelfacts.go: the tunnel class on the daemon's events and rows, and the tunnel facts of the
// status (desktop-split 5.3, Req 7.1, 7.3, 7.7). internal/tunnel decides what a flow is for
// counting: a carrier's encrypted transport to its peer, an application's flow whose route leaves
// through a tunnel interface (inner), or ordinary. This file asks it for every event (an inner one
// twice: for the class and for its interface) and writes the answer into the API event, and builds the status section and the status record's line from
// the same facts. tunnelscan.go runs the process scan and the interface read off the event pump;
// tunnelroute.go bounds the route lookups the pump can make.
//
// Fail-safe implications. The class informs counting only (7.7): the kernel has fixed the verdict
// before the daemon reads the event, mark runs after toEvent copied that verdict, and it writes
// two fields of the API event and nothing else. The functions that name a class or the tunnel facts
// are pinned in tunnelguard_test.go (here and in internal/api), so a new reader on the way to the
// log line, the learned file, the rules, the maps, the overlay or the trial fails that guard. The
// guard reads source: a class read by reflection, by searching an encoded line or through the API
// itself passes it; the pump test that compares a run with and without the tunnel state catches
// such a reader for the flows it sends. Every doubt answers ordinary, so a failure hides no traffic from the totals: no scan yet,
// a scan older than tunnelKeep, a lookup cut short. Nothing here can make the daemon exit, deny
// or change a mode.
package main

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/norandom/snitch/internal/api"
	snitchbpf "github.com/norandom/snitch/internal/bpf"
	"github.com/norandom/snitch/internal/clean"
	"github.com/norandom/snitch/internal/tunnel"
)

// tunnelListPath is the operator's list of further tunnel programs (design "internal/tunnel").
const tunnelListPath = "/etc/snitch/tunnels"

const (
	tunnelScanEvery = 10 * time.Second // the design's scan period, also the period of the interface read
	// tunnelKeep is how long a scan classifies: a complete scan stays in use for this long while
	// newer scans are cut short or fail, and no scan at all is used once it is this old. Six scan
	// periods bridge a few cut-short scans (any user can force one: 5.1's limit 10) without a
	// carrier's rows flipping to ordinary, and a scan that hangs stops marking within a minute.
	tunnelKeep     = 60 * time.Second
	maxTunnelItems = 32  // entries of one list, and problems, the status shows
	maxTunnelText  = 240 // cells of one string the status shows
)

// mark gives ev the tunnel class of the flow behind e: transport, or inner with the interface its
// route leaves through. An ordinary flow, and an inner answer whose interface the second asking
// cannot name (the route changed in between, or the lookup was refused), leave ev as it is. A nil
// side (the API without the classification) marks nothing.
func (t *tunnelSide) mark(ev api.Event, e *snitchbpf.SnitchEvent) api.Event {
	if t == nil {
		return ev
	}
	f := tunnel.Flow{Exe: tunnel.Exe(exeKeyOf(e)), Pid: e.Pid, Addr: addrOf(e), Proto: e.Proto, Port: e.Dport}
	switch t.state(t.now()).ClassifyRoute(f, t.routes) {
	case tunnel.Transport:
		ev.Tunnel = api.TunnelTransport
	case tunnel.Inner:
		if via, ok := t.routes.Via(f.Addr); ok {
			ev.Tunnel, ev.TunnelVia = api.TunnelInner, string(clean.Text(via))
		}
	}
	return ev
}

// inUse is the scan that classifies at now: the newest when it read the whole process table, else
// the last complete one while it is younger than tunnelKeep, else the newest; and none once that
// is tunnelKeep old.
func (t *tunnelSide) inUse(now time.Time) *scanResult {
	n := t.newest.Load()
	if n == nil {
		return nil
	}
	if g := t.good.Load(); !n.complete && g != nil && now.Sub(g.at) < tunnelKeep {
		return g
	}
	if now.Sub(n.at) < tunnelKeep {
		return n
	}
	return nil
}

// state is inUse's state; nil (everything ordinary, inner included) when no scan is in use.
func (t *tunnelSide) state(now time.Time) *tunnel.State {
	if r := t.inUse(now); r != nil {
		return r.state
	}
	return nil
}

// status is the status reply's tunnel section; nil for a nil side.
func (t *tunnelSide) status() *api.TunnelStatus {
	if t == nil {
		return nil
	}
	now := t.now()
	use, newest := t.inUse(now), t.newest.Load()
	var used, last tunnel.Facts
	s := &api.TunnelStatus{Holders: "not known: no process scan has finished"}
	if use != nil {
		used, s.Scanned = use.state.Facts(), use.at.UTC().Format(time.RFC3339)
	}
	if newest != nil {
		last = newest.state.Facts()
		s.Holders, s.Partial = text(holdersText(newest.holders)), last.Partial
	}
	rf := t.routes.Facts()
	var cut []string
	s.Carriers, cut = shown(used.Carriers, "carriers", cut)
	s.Held, cut = shown(used.Interfaces, "held interfaces", cut)
	s.Interfaces, cut = shown(rf.Tunnels, "tunnel interfaces", cut)
	s.WireGuard, cut = shown(rf.WireGuard, "kernel WireGuard interfaces", cut)
	s.Note, s.OverBudget, s.Slow = text(rf.Note), rf.OverBudget, t.gate.slow.Load()
	problems := append(append(append(t.health(now, use, newest), unheld(rf, use, used)...), last.Problems...), rf.Problems...)
	if problems = append(problems, cut...); len(problems) > 0 {
		shownProblems, more := shown(problems, "problems", nil)
		s.Problems = append(shownProblems, more...)
	}
	return s
}

// holdersText is the holders fact. The probe sees capabilities and Yama only, so "capabilities
// present" says that, not that the check works: a confinement such as AppArmor or seccomp can
// still refuse it, which shows as a tun interface without a recognised holder (unheld).
func holdersText(why string) string {
	if why == "" {
		return "capabilities present"
	}
	return "not checked: " + why + "; only listed programs are carriers"
}

// unheld is an observation about the tun interfaces (not kernel WireGuard) the scan in use found no
// recognised holder for. It is not an error: a container's VPN, a persistent device nobody holds,
// and a check the daemon's confinement refuses all look the same from here.
func unheld(rf tunnel.RouteFacts, use *scanResult, used tunnel.Facts) []string {
	if use == nil {
		return nil
	}
	var names []string
	for _, n := range rf.Tunnels {
		if !slices.Contains(rf.WireGuard, n) && !slices.Contains(used.Interfaces, n) {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil
	}
	return []string{"tun interface " + strings.Join(names, ", ") + " has no recognised holder (another network " +
		"namespace, a persistent device, or a refused check); its holder's traffic counts as ordinary unless the holder is listed"}
}

// health is what the status says about the scans themselves: none yet, none in use, an older
// complete one in use, and work that has been running longer than it should: a scan or an
// interface read past a scan period, a route lookup past a second.
func (t *tunnelSide) health(now time.Time, use, newest *scanResult) []string {
	var out []string
	switch {
	case newest == nil:
		out = append(out, "no process scan has finished: nothing is marked yet")
	case use == nil:
		out = append(out, "the newest process scan, of "+stampText(newest.at)+", is older than "+keepText+": nothing is marked")
	case use != newest:
		out = append(out, "the newest process scan, of "+stampText(newest.at)+", was cut short or failed: the complete scan of "+
			stampText(use.at)+" classifies until it is "+keepText+" old")
	}
	for _, w := range []struct {
		what  string
		f     *flight
		after time.Duration
	}{{"a process scan", &t.scanning, tunnelScanEvery}, {"an interface read", &t.refreshing, tunnelScanEvery},
		{"a route lookup (no other starts until it returns)", &t.gate.inflight, time.Second}} {
		if d := w.f.running(now); d > w.after {
			out = append(out, fmt.Sprintf("%s has been running for %v", w.what, d.Round(time.Second)))
		}
	}
	return out
}

// keepText is tunnelKeep as the status writes it.
var keepText = fmt.Sprintf("%.0fs", tunnelKeep.Seconds())

func stampText(at time.Time) string { return at.UTC().Format(time.RFC3339) }

// shown is list cleaned and cut to maxTunnelItems, never nil; a cut adds one problem to cut.
func shown(list []string, what string, cut []string) ([]string, []string) {
	out := make([]string, 0, min(len(list), maxTunnelItems))
	for _, s := range list[:min(len(list), maxTunnelItems)] {
		out = append(out, text(s))
	}
	if len(list) > maxTunnelItems {
		cut = append(cut, fmt.Sprintf("%d more %s not shown", len(list)-maxTunnelItems, what))
	}
	return out, cut
}

// text is s cleaned for display and cut to maxTunnelText cells.
func text(s string) string { return string(clean.Middle(clean.Text(s), maxTunnelText)) }

// tunnelLines is the status record's tunnels value: the facts, then the note and each problem,
// separated by tabs, which cleaned text cannot contain. "" for no section.
func tunnelLines(s *api.TunnelStatus) string {
	if s == nil {
		return ""
	}
	facts := fmt.Sprintf("carriers %s; held %s; interfaces %s; holders %s; scanned %s", listText(s.Carriers),
		listText(s.Held), listText(s.Interfaces), s.Holders, orNone(s.Scanned))
	for _, extra := range []struct {
		on   bool
		text string
	}{{s.Partial, "partial"}, {s.OverBudget > 0, fmt.Sprintf("over budget %d", s.OverBudget)}, {s.Slow > 0, fmt.Sprintf("slow %d", s.Slow)}} {
		if extra.on {
			facts += "; " + extra.text
		}
	}
	lines := []string{facts}
	if s.Note != "" {
		lines = append(lines, "note: "+s.Note)
	}
	for _, p := range s.Problems {
		lines = append(lines, "problem: "+p)
	}
	return strings.Join(lines, "\t")
}

func listText(l []string) string { return orNone(strings.Join(l, ", ")) }

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// tunnelsLine is the status writer's delegate: "" without the classification.
func (d *daemon) tunnelsLine() string { return tunnelLines(d.api.tunnel.status()) }
