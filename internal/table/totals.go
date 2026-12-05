// totals.go decides which rows the totals count (Req 7.2). Traffic through a tunnel is seen
// twice: as the application's own flow to an address inside the tunnel (an inner row) and as
// the tunnel daemon's encrypted copy of it to its peer (a transport row). The totals count it
// once, as the application's: transport is left out unless the caller includes it, inner rows
// count in both cases. What is left out is summed, with the programs that sent it, so the
// screen can say how much and whose (Req 7.3).
//
// Fail-safe implications: none on kernel egress. Pure selection over store entries; the class
// is the daemon's label after the kernel's verdict and decides nothing here but what is summed.
package table

import (
	"cmp"
	"slices"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/clean"
)

const (
	// TransportMark marks a row of tunnel transport, distinguishable without colour.
	TransportMark clean.Safe = "[transport]"
	// TransportTag is the short form of TransportMark for a column too narrow for it.
	TransportTag clean.Safe = "[T]"
)

// Carried sums the tunnel transport of a store: its rows, its bytes and, by the naming rule,
// the programs that sent some of them, the most bytes first.
type Carried struct {
	Rows    int
	Bytes   uint64
	Senders []clean.Safe
}

// Transport reports whether an entry is a tunnel daemon's transport to its peer.
func Transport(e api.Entry) bool {
	return e.Tunnel == api.TunnelTransport
}

// transportLast orders a program's own source before its transport source when both sent as
// much, so equal sources keep one order from one redraw to the next.
func transportLast(e api.Entry) int {
	if Transport(e) {
		return 1
	}
	return 0
}

// Counted returns the rows the totals count: s itself when transport is included, else s
// without its transport rows. A store without transport rows is returned unchanged.
func Counted(s Store, transport bool) Store {
	if transport || TransportIn(s).Rows == 0 {
		return s
	}
	next := make(map[Key]api.Entry, len(s.entries))
	for k, e := range s.entries {
		if !Transport(e) {
			next[k] = e
		}
	}
	return Store{entries: next}
}

type carrier struct {
	label clean.Safe
	bytes uint64
}

// TransportIn sums the transport rows of s. A program is named when one of its transport rows
// sent bytes, as a program counts in the egress graph's heading; of the labels its rows give
// (a path-less program's rows can carry different process names) the first in order is used.
func TransportIn(s Store) Carried {
	var c Carried
	by := make(map[string]*carrier)
	for k, e := range s.entries {
		if !Transport(e) {
			continue
		}
		c.Rows++
		c.Bytes += e.BytesSent
		if e.BytesSent == 0 {
			continue
		}
		label := Label(e.Program, e.Path, e.Comm)
		if cr := by[k.Who]; cr == nil {
			by[k.Who] = &carrier{label: label, bytes: e.BytesSent}
		} else {
			cr.bytes += e.BytesSent
			cr.label = min(cr.label, label)
		}
	}
	all := make([]*carrier, 0, len(by))
	for _, cr := range by {
		all = append(all, cr)
	}
	slices.SortFunc(all, func(a, b *carrier) int { return cmp.Or(cmp.Compare(b.bytes, a.bytes), cmp.Compare(a.label, b.label)) })
	for _, cr := range all {
		c.Senders = append(c.Senders, cr.label)
	}
	return c
}
