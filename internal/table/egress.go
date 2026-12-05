// egress.go aggregates egress byte flows per source and destination for the egress graph,
// and computes the logarithmic bar scale (1 KiB to largest flow) and eighth-cell bars. A
// source is a program, or a program's rows of one origin (origin.go), or a program's tunnel
// transport rows when the caller's store holds them (totals.go).
//
// Fail-safe implications: none on kernel egress. Pure data transformation over store entries.
package table

import (
	"cmp"
	"math"
	"slices"
	"strings"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/clean"
)

const (
	scaleFloorBytes = 1024 // 1 KiB lower bound of the logarithmic scale
	scaleMinBiggest = 2048 // 2 KiB denominator floor avoids ln(1) = 0
	scaleMinFrac    = 0.04
)

var barBlocks = []rune{' ', '▏', '▎', '▍', '▌', '▋', '▊', '▉', '█'}

// Dest is one destination under a sender in the egress graph, named by hostname when known
// or by IP address otherwise.
type Dest struct {
	Name  clean.Safe
	Bytes uint64
}

// Flow is one source of the egress graph: a program's aggregated egress bytes, rate, top
// destinations, and the count and byte total of any remaining destinations. A program's rows
// made without an event are a source of their own: the origin mark follows the program in
// Sender and Dests is empty, because no destination was recorded for them. A program's tunnel
// transport rows are one too: Transport is set and Sender is the program's plain name, which
// the egress graph marks to fit its column.
type Flow struct {
	Sender    clean.Safe
	Total     uint64
	Rate      float64
	Dests     []Dest
	More      int
	MoreBytes uint64
	Transport bool
}

type destKey struct {
	named bool
	label clean.Safe
}

type senderKey struct {
	who, origin string
	transport   bool
}

type senderFlow struct {
	who    string
	newest leaf
	total  uint64
	rate   float64
	dests  map[destKey]uint64
}

// Flows returns up to top programs that sent bytes, ordered largest Total first, each with
// up to per destinations ordered largest Bytes first and any remainder summed into More
// and MoreBytes.
func Flows(s Store, top, per int) []Flow {
	if s.Len() == 0 || top <= 0 {
		return nil
	}
	if per < 0 {
		per = 0
	}
	senders := groupFlows(s)
	if len(senders) == 0 {
		return nil
	}
	if len(senders) > top {
		senders = senders[:top]
	}
	out := make([]Flow, len(senders))
	for i, sf := range senders {
		out[i] = buildFlow(sf, per)
	}
	return out
}

func groupFlows(s Store) []*senderFlow {
	bySender := make(map[senderKey]*senderFlow)
	for k, e := range s.entries {
		if e.BytesSent != 0 && !isBucket(e) && flowSource(e) {
			addFlow(bySender, k, e)
		}
	}
	out := make([]*senderFlow, 0, len(bySender))
	for _, sf := range bySender {
		out = append(out, sf)
	}
	slices.SortFunc(out, compareSenders)
	return out
}

// addFlow books one entry under its source: the program, its rows of one origin, or its transport.
func addFlow(bySender map[senderKey]*senderFlow, k Key, e api.Entry) {
	lf := leaf{key: k, entry: e, last: parseLastSeen(e.LastSeen)}
	key := senderKey{who: k.Who, origin: markedOrigin(e.Origin), transport: Transport(e)}
	sf := bySender[key]
	if sf == nil {
		sf = &senderFlow{who: k.Who, newest: lf, dests: make(map[destKey]uint64)}
		bySender[key] = sf
	}
	if compareLeaf(lf, sf.newest) < 0 {
		sf.newest = lf
	}
	sf.total += e.BytesSent
	sf.rate += e.Rate
	if e.Name != "" || e.Addr != "" {
		sf.dests[flowDestKey(e)] += e.BytesSent
	}
}

// flowSource reports whether an entry is a source of the graph: a row an event made needs a
// destination; a row made without an event stands as its own, marked source.
func flowSource(e api.Entry) bool {
	return Mark(e.Origin) != "" || e.Name != "" || e.Addr != ""
}

func compareSenders(a, b *senderFlow) int {
	return cmp.Or(cmp.Compare(b.total, a.total), cmp.Compare(a.who, b.who),
		cmp.Compare(a.newest.key.Origin, b.newest.key.Origin), cmp.Compare(transportLast(a.newest.entry), transportLast(b.newest.entry)))
}

// Programs reports how many programs sent bytes in s. A program's rows without an event are
// marked sources in Flows; here they are the same program.
func Programs(s Store) int {
	seen := make(map[string]bool)
	for _, sf := range groupFlows(s) {
		seen[sf.who] = true
	}
	return len(seen)
}

func flowDestKey(e api.Entry) destKey {
	if e.Name != "" {
		return destKey{named: true, label: clean.Name(e.Name)}
	}
	return destKey{label: clean.Text(e.Addr)}
}

func buildFlow(sf *senderFlow, per int) Flow {
	dests := make([]Dest, 0, len(sf.dests))
	for dk, bytes := range sf.dests {
		dests = append(dests, Dest{Name: dk.label, Bytes: bytes})
	}
	slices.SortFunc(dests, func(a, b Dest) int {
		return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(a.Name, b.Name))
	})
	var more int
	var moreBytes uint64
	if len(dests) > per {
		for _, d := range dests[per:] {
			moreBytes += d.Bytes
		}
		more = len(dests) - per
		dests = dests[:per]
	}
	return Flow{
		Sender:    Sender(sf.newest.entry),
		Total:     sf.total,
		Rate:      sf.rate,
		Dests:     dests,
		More:      more,
		MoreBytes: moreBytes,
		Transport: Transport(sf.newest.entry),
	}
}

// Scale maps a byte count b against biggest onto [0, 1] using a logarithmic scale from
// 1 KiB to max(biggest, 2 KiB), floored at 0.04 for positive counts so small flows stay visible.
func Scale(b, biggest uint64) float64 {
	if b == 0 {
		return 0
	}
	num := math.Log(float64(max(b, scaleFloorBytes)) / scaleFloorBytes)
	den := math.Max(1e-9, math.Log(float64(max(biggest, scaleMinBiggest))/scaleFloorBytes))
	return min(1.0, max(scaleMinFrac, num/den))
}

// Bar renders frac (in [0, 1]) as up to width horizontal block characters at 1/8-cell
// precision, returning at least one eighth-block when frac > 0 and width > 0.
func Bar(frac float64, width int) clean.Safe {
	if !(frac > 0) || width <= 0 {
		return ""
	}
	frac = min(frac, 1.0)
	cells := frac * float64(width)
	var b strings.Builder
	b.Grow(width * 3)
	for i := range width {
		part := min(1.0, max(0.0, cells-float64(i)))
		if part <= 0 {
			break
		}
		idx := max(1, int(math.RoundToEven(part*8)))
		b.WriteRune(barBlocks[idx])
	}
	return clean.Text(b.String())
}
