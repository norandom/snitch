// tunnel.go counts tunnelled traffic once on screen (Req 7.2, 7.3, 7.4). The key v switches
// tunnel transport, a tunnel daemon's encrypted copy of traffic an application's inner row
// already counts, into and out of the egress graph's totals; it is left out at start. The
// overview lists every row with its own bytes whatever the switch says.
//
// In the overview a mark costs no fact a row showed before: no title and no pane line is cut
// to make room for one. A row gets `[transport]` or `[via tailscale0]` (else `[inner]`) after
// its title only when the whole title and the whole mark fit; otherwise an address row carries
// a one-cell marker, T or I, in its empty arrow slot, and a row that sums others carries none.
// The detail pane names the class on the first line with room for it whole. A transport
// source of the graph, which exists only while v counts transport, is marked `[transport]`
// when the name and mark fit its column, else `[T]` after the name cut to the cells left. The
// graph's third line says how much transport it leaves out or counts, and whose.
//
// Fail-safe implications: none on kernel egress. The class is the daemon's label after the
// kernel's verdict; the switch changes what the graph sums and shows, and writes nothing. The
// interface name, the wire string this file adds to the screen, passes through internal/clean
// and is cut to 15 cells.
package tui

import (
	"fmt"
	"slices"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/clean"
	"github.com/norandom/snitch/internal/table"
)

const (
	// viaCells is the longest interface name the kernel allows (IFNAMSIZ - 1); a longer name
	// on the wire is cut to it.
	viaCells = 15
)

// slots are the one-cell markers of an address row whose mark does not fit beside its title.
var slots = map[string]string{api.TunnelTransport: "T ", api.TunnelInner: "I "}

// onTransport is the key v: transport into or out of the graph's totals, said on the notice
// line in both views and redrawn at once in the graph. With no transport in the window the
// notice says so instead of showing zeros.
func onTransport(m Model, _ Key, now time.Time) (Model, []Effect) {
	m.transport = !m.transport
	text := map[bool]string{true: "egress graph counts tunnel transport", false: "egress graph leaves tunnel transport out"}[m.transport]
	if table.TransportIn(m.store).Bytes == 0 {
		text += "; none in this window"
	}
	m.notice = clean.Text(text + map[bool]string{true: " (v: leave out)", false: " (v: include)"}[m.transport])
	if m.graph {
		m = recomputeFlows(m, now)
	}
	return m, nil
}

// countFlows is the graph over the rows its totals count, and the sum of the store's transport.
func countFlows(m Model) ([]table.Flow, uint64, int, table.Carried) {
	flows, bytes, progs := computeFlows(countedStore(m))
	return flows, bytes, progs, table.TransportIn(m.store)
}

// countedStore is the store the graph's totals are taken from.
func countedStore(m Model) table.Store {
	return table.Counted(m.store, m.transport)
}

// carriedData is the transport the graph's heading reports: the sum taken with the graph's
// flows, so the two lines agree, or a fresh one before the graph was first computed.
func carriedData(m Model) table.Carried {
	if !m.flowsAt.IsZero() {
		return m.carried
	}
	return table.TransportIn(m.store)
}

// transportLine is the graph heading's third line: blank while no transport bytes are in the
// window or byte counting is off, else what the totals leave out or include, whose, and the
// key that changes it.
func transportLine(m Model) Line {
	c := carriedData(m)
	if c.Bytes == 0 || (m.status != nil && !m.status.Counting) {
		return Line{}
	}
	verb, key, style := "left out", "include", Warn
	if m.transport {
		verb, key, style = "included", "leave out", Dim
	}
	head := clean.Text(fmt.Sprintf(" tunnel transport %s: %s from ", verb, clean.Size(c.Bytes)))
	tail := clean.Text("   v: " + key)
	who := carriersOf(c, max(minWidth, m.size.W)-clean.Width(head)-clean.Width(tail))
	return Line{{Text: clean.Join(head, who, tail), Style: style}}
}

// carriersOf names the programs whose transport c sums when every name fits in room cells,
// else counts them.
func carriersOf(c table.Carried, room int) clean.Safe {
	var names clean.Safe
	for i, s := range c.Senders {
		names = clean.Join(names, map[bool]clean.Safe{true: clean.Const(", ")}[i > 0], s)
	}
	if clean.Width(names) <= room {
		return names
	}
	return clean.Text(map[bool]string{true: "1 program", false: fmt.Sprintf("%d programs", len(c.Senders))}[len(c.Senders) == 1])
}

// sourceLabel is a graph source's label in n cells: the name cut as the column cuts it, and
// for a transport source the mark after it, [transport] when the whole name and mark fit,
// else [T] after the name cut to the n-4 cells left.
func sourceLabel(f table.Flow, n int) clean.Safe {
	if !f.Transport {
		return clean.Middle(f.Sender, n)
	}
	if clean.Width(f.Sender)+1+clean.Width(table.TransportMark) <= n {
		return clean.Join(f.Sender, clean.Const(" "), table.TransportMark)
	}
	return clean.Join(clean.Middle(f.Sender, max(1, n-1-clean.Width(table.TransportTag))), clean.Const(" "), table.TransportTag)
}

// rowClass is the class a row shows: transport when any row it sums is transport, inner for
// an address row whose route leads into a tunnel, and none otherwise; with the entry behind it.
func rowClass(m Model, r table.Row) (string, api.Entry) {
	if r.Level == table.Bucket || len(r.Keys) == 0 {
		return "", api.Entry{}
	}
	for _, k := range r.Keys {
		if e, _ := m.store.Get(k); table.Transport(e) {
			return api.TunnelTransport, e
		}
	}
	if e, _ := m.store.Get(r.Keys[0]); r.Level == table.Address && e.Tunnel == api.TunnelInner {
		return api.TunnelInner, e
	}
	return "", api.Entry{}
}

// fittedMark is the first textual mark of a row (the interface's before the plain inner)
// that fits whole after the whole title in the title column of titleW cells, or none.
func fittedMark(m Model, r table.Row, titleW int) clean.Safe {
	class, e := rowClass(m, r)
	marks := map[string][]clean.Safe{api.TunnelTransport: {table.TransportMark}, api.TunnelInner: {clean.Const("[inner]")}}[class]
	if class == api.TunnelInner && e.TunnelVia != "" {
		marks = slices.Insert(marks, 0, clean.Join(clean.Const("[via "), viaName(e), clean.Const("]")))
	}
	room := titleW - 2*r.Depth - 2
	for _, mark := range marks {
		if clean.Width(r.Title)+1+clean.Width(mark) <= room {
			return mark
		}
	}
	return ""
}

// markRow returns r with its fitted mark after its title, or r as it is.
func markRow(m Model, r table.Row, titleW int) table.Row {
	if mark := fittedMark(m, r, titleW); mark != "" {
		r.Title = clean.Join(r.Title, clean.Const(" "), mark)
	}
	return r
}

// rowSlot is the two cells before a row's title: the open or closed arrow of a row with
// children, and for an address row whose class has no textual mark that fits, its marker.
func rowSlot(m Model, r table.Row, titleW int) string {
	if r.HasKids {
		return map[bool]string{true: "v ", false: "> "}[r.Open]
	}
	if class, _ := rowClass(m, r); class != "" && fittedMark(m, r, titleW) == "" {
		return slots[class]
	}
	return "  "
}

// viaName is an inner row's interface, sanitised and cut to the kernel's longest name.
func viaName(e api.Entry) clean.Safe {
	return clean.Middle(clean.Text(e.TunnelVia), viaCells)
}

// tunnelPane names the class of an address row in its detail pane (lines: path, program,
// remote, traffic, mode, rule, and the line for a second rule or the trace). The class goes at
// the end of the first of the remote and traffic lines with room for it whole, else on the
// last line when that is free, else at the end of the mode line, after the word tunnel so it
// does not read as part of the mode, when it fits; no line is cut for it, and when none has
// room the pane shows it nowhere (the row's marker still does).
func tunnelPane(m Model, row table.Row, lines []Line) []Line {
	class, e := rowClass(m, row)
	if row.Level != table.Address || class == "" || len(lines) != 7 {
		return lines
	}
	value := paneValue(class, e)
	tag := clean.Join(clean.Const("  "), map[bool]clean.Safe{true: clean.Const("tunnel ")}[class == api.TunnelTransport], value)
	out := slices.Clone(lines)
	w := max(minWidth, m.size.W)
	for _, c := range []struct {
		i   int
		tag clean.Safe
	}{{2, tag}, {3, tag}, {6, ""}, {4, clean.Join(clean.Const("  tunnel "), value)}} {
		switch {
		case c.tag == "" && lineWidth(out[6]) == 0:
			out[6] = Line{{Text: clean.Join(clean.Const(" tunnel    "), value), Style: Plain}}
			return out
		case c.tag != "" && lineWidth(out[c.i])+clean.Width(c.tag) <= w:
			out[c.i] = append(slices.Clone(out[c.i]), Span{Text: c.tag, Style: Plain})
			return out
		}
	}
	return lines
}

// paneValue is what the pane says of a class: transport, or inner and the interface.
func paneValue(class string, e api.Entry) clean.Safe {
	if class == api.TunnelTransport {
		return clean.Const("transport")
	}
	if e.TunnelVia == "" {
		return clean.Const("inner")
	}
	return clean.Join(clean.Const("inner via "), viaName(e))
}

// lineWidth is the cell width of a line.
func lineWidth(l Line) int {
	n := 0
	for _, s := range l {
		n += clean.Width(s.Text)
	}
	return n
}
