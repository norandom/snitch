// routelinks.go: the tunnel interfaces of the route side (task 5.2): what one link read knows
// (Refresh), the facts the status shows of it (Facts) and the kernel WireGuard note. routes.go
// says what makes an interface a tunnel and why.
//
// Fail-safe implications: none on kernel egress. A link read that fails, a link with no index or
// an invalid name, and a link of any other kind leave that interface unknown, and a route into an
// unknown interface is not inner.
package tunnel

import (
	"fmt"
	"slices"
	"strings"
)

// The link kinds that are tunnels, as Link.Kind carries them.
const (
	KindTun       = "tun"       // a layer-3 tun device: a userspace tunnel holds it
	KindWireGuard = "wireguard" // kernel WireGuard: no program holds it, the kernel encrypts
)

const (
	maxLinks     = 256 // tunnel interfaces kept from one link read
	maxNoteLinks = 8   // kernel WireGuard interfaces named in the note
)

// Link is one interface of the daemon's network namespace as a link read shows it.
type Link struct {
	Index int32
	Name  string
	Kind  string // KindTun or KindWireGuard; the real reader returns no other kind
}

// RouteFacts are what the status shows of the route side.
type RouteFacts struct {
	Tunnels    []string // the tunnel interfaces of the last link read, sorted
	WireGuard  []string // those of kind wireguard, sorted
	Note       string   // set when a kernel WireGuard interface exists
	Problems   []string // why the route side knows less than it could
	OverBudget uint64   // lookups refused by the budget since NewRoutes; each answered not inner
}

// links is one link read: immutable, shared through an atomic pointer.
type links struct {
	byIndex map[int32]string // tunnel interfaces by index
	facts   RouteFacts
}

// Refresh reads the tunnel interfaces once. It is a link dump, which the kernel may serve under
// its routing lock, so the daemon calls it off the event pump. A failed read leaves no tunnel
// interface known, so nothing is Inner until a read succeeds.
func (r *Routes) Refresh() {
	got, err := r.src.Links()
	next := &links{byIndex: map[int32]string{}}
	problems := r.watchProblems()
	if err != nil {
		got, problems = nil, append(problems, "interfaces not read: "+err.Error())
	}
	var wg []string
	for _, l := range got {
		if len(next.byIndex) >= maxLinks {
			problems = append(problems, fmt.Sprintf("more than %d tunnel interfaces: the rest are not known", maxLinks))
			break
		}
		if l.Index <= 0 || !validIfName(l.Name) || (l.Kind != KindTun && l.Kind != KindWireGuard) {
			continue
		}
		next.byIndex[l.Index] = l.Name
		if l.Kind == KindWireGuard {
			wg = append(wg, l.Name)
		}
	}
	next.facts = RouteFacts{Tunnels: sortedNames(next.byIndex), WireGuard: sortedCopy(wg), Note: wireGuardNote(wg), Problems: problems}
	r.links.Store(next)
}

func (r *Routes) watchProblems() []string {
	if r.src.Changed != nil {
		return nil
	}
	return []string{"route changes are not watched: every inner answer costs a route lookup, within the lookup budget"}
}

// wireGuardNote states what is and is not visible for kernel WireGuard. That its transport passes
// no hook is from the kernel source (drivers/net/wireguard/socket.c sends through
// udp_tunnel_xmit_skb from the kernel, with no program's socket call for the hooks to see);
// untested on a host.
func wireGuardNote(names []string) string {
	if len(names) == 0 {
		return ""
	}
	names = sortedCopy(names)
	shown := strings.Join(names[:min(len(names), maxNoteLinks)], ", ")
	if len(names) > maxNoteLinks {
		shown += fmt.Sprintf(" and %d more", len(names)-maxNoteLinks)
	}
	return "kernel WireGuard (" + shown + "): the kernel sends its encrypted transport itself, not " +
		"through a program's socket call, so snitch's hooks are not expected to see, count or decide it; " +
		"flows routed into it are marked inner"
}

// Facts returns the facts of the last link read; the slices are copies the caller may keep.
func (r *Routes) Facts() RouteFacts {
	if r == nil {
		return RouteFacts{}
	}
	f := r.links.Load().facts
	r.mu.Lock()
	over := r.over
	r.mu.Unlock()
	return RouteFacts{Tunnels: slices.Clone(f.Tunnels), WireGuard: slices.Clone(f.WireGuard), Note: f.Note,
		Problems: slices.Clone(f.Problems), OverBudget: over}
}

func sortedNames(m map[int32]string) []string {
	out := make([]string, 0, len(m))
	for _, n := range m {
		out = append(out, n)
	}
	return sortedCopy(out)
}

func sortedCopy(s []string) []string {
	out := slices.Clone(s)
	slices.Sort(out)
	return slices.Compact(out)
}
