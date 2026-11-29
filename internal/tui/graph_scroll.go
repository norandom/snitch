// graph_scroll.go keeps the egress graph inside the terminal: its source and destination
// lines are a window of graphPage lines that the movement keys scroll, so a full graph
// (graphTop sources of graphPer destinations and a "+ N more" line each) stays reachable to
// its last line and the key line stays on screen.
//
// Fail-safe implications: none on kernel egress. Pure state transitions and rendering over
// clean.Safe values; scrolling never reads files or triggers writes.
package tui

import (
	"fmt"
	"time"

	"github.com/norandom/snitch/internal/clean"
)

// graphChrome is the graph's lines around its flow window: the header, the three heading
// lines, the line under the window, the separator and the seven bottom lines.
const graphChrome = 13

func (m Model) graphPage() int {
	return max(1, m.size.H-graphChrome)
}

// clampGraphOff bounds off to the offsets that keep a full window of page lines out of n.
func clampGraphOff(off, n, page int) int {
	return max(0, min(off, n-page))
}

// onMoveOrScroll is the movement keys: they scroll the graph and move the overview's cursor.
func onMoveOrScroll(m Model, k Key, now time.Time) (Model, []Effect) {
	if m.graph {
		return scrollGraph(m, k.Name), nil
	}
	return onMove(m, k, now)
}

// scrollGraph moves the graph window by one line, one page, or to its first or last line.
func scrollGraph(m Model, key string) Model {
	flows, _, _ := graphData(m)
	if len(flows) == 0 {
		m.graphOff = 0
		return m
	}
	n, page := len(renderFlows(flows, max(minWidth, m.size.W))), m.graphPage()
	off := clampGraphOff(m.graphOff, n, page)
	switch key {
	case "up":
		off--
	case "down":
		off++
	case "pgup":
		off -= page
	case "pgdown":
		off += page
	case "home":
		off = 0
	case "end":
		off = n
	}
	m.graphOff = clampGraphOff(off, n, page)
	return m
}

// graphWindow returns the lines of flowLines that fit the graph window and the line under
// it: blank when every line fits, else which lines are shown and how to scroll.
func graphWindow(m Model, flowLines []Line) []Line {
	n, page := len(flowLines), m.graphPage()
	if n <= page {
		return append(flowLines, Line{})
	}
	off := clampGraphOff(m.graphOff, n, page)
	pos := fmt.Sprintf(" lines %d-%d of %d   ↑↓ pgup/pgdown home/end: scroll", off+1, off+page, n)
	out := append([]Line{}, flowLines[off:off+page]...)
	return append(out, Line{{Text: clean.Text(pos), Style: Dim}})
}
