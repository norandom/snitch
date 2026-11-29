// trace.go: the detail pane's trace line (desktop-split 6.3, 6.4). The pane keeps its seven
// lines, so the page size the overview derives from it does not move with the cursor, and its
// mode line stays (tui 2.5): the trace goes on the pane's seventh line. That line is blank when
// the pane lists at most one rule for the row (programRules), so then nothing else moves; with
// two rules or more it holds the second rule, and the first rule line then says how many more
// there are (" (+N more)"), the rule's text shortened in the middle when the line would not
// fit, so that the whole count lies within the terminal's width. A row without a trace keeps
// its pane as it was. The trace is the one rendering the tray's question note shares
// (ask.Trace), sanitised for the terminal. A chain too long for the line shows its nearest
// steps and says so; at the pane's width of 80 columns or more the mark of a chain the
// kernel cut still ends the line.
//
// Fail-safe implications: none on kernel egress. A read over the store; nothing is written.
package tui

import (
	"fmt"
	"strings"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/clean"
	"github.com/norandom/snitch/internal/table"
)

// traceLabel opens the pane's trace line, as programLabel opens its program line.
const traceLabel = " trace     "

// stepsLeftOut closes a trace line that does not show every step of its chain.
const stepsLeftOut = " › …"

// paneTail is the pane's last three lines: the mode line and the two rule lines
// (detailRulesLines), with the trace line in place of the second when the row's most recent
// entry (rowEntry) carries a trace. With two rules or more the first rule line then counts the
// rules it no longer shows.
func paneTail(m Model, row table.Row, modeTxt clean.Safe) []Line {
	tail := append([]Line{modeLine(modeTxt)}, detailRulesLines(m, row)...)
	trace, traced := traceLine(m, row)
	if !traced {
		return tail
	}
	if n := len(programRules(m, row)); n > 1 {
		tail[1] = withCount(tail[1], n-1, m.size.W)
	}
	tail[2] = trace
	return tail
}

// withCount is a rule line followed by the count of the rules the pane no longer shows, the
// line's text shortened in the middle (clean.Middle) so that the whole count fits in w columns.
func withCount(rule Line, more, w int) Line {
	suffix := clean.Text(fmt.Sprintf(" (+%d more)", more))
	out := make(Line, len(rule), len(rule)+1)
	copy(out, rule)
	if room := max(1, w-clean.Width(suffix)); len(out) > 0 && clean.Width(out[0].Text) > room {
		out[0].Text = clean.Middle(out[0].Text, room)
	}
	return append(out, Span{Text: suffix, Style: Plain})
}

// modeLine is the pane's mode line.
func modeLine(modeTxt clean.Safe) Line {
	return Line{{Text: clean.Join(clean.Const(" mode      "), modeTxt), Style: Plain}}
}

// traceLine is the pane's trace line for the row's most recent entry when it carries a process
// trace, fitted to the terminal's width.
func traceLine(m Model, row table.Row) (Line, bool) {
	e := rowEntry(m, row)
	if len(e.Trace) == 0 {
		return Line{}, false
	}
	text := fitTrace(e.Trace, e.TraceCut, m.size.W-len(traceLabel))
	return Line{{Text: clean.Text(traceLabel + string(text)), Style: Plain}}, true
}

// fitTrace is a trace's text for the room it has: the shared rendering when it fits; else the
// nearest steps that fit, closed by fittedTail. A first step too long for the line is
// shortened in the middle, keeping its end, where that tail stands.
func fitTrace(steps []api.TraceStep, cut bool, room int) clean.Safe {
	line := clean.Text(ask.Trace(steps, cut))
	room = max(1, room)
	if clean.Width(line) <= room {
		return line
	}
	names := stepNames(steps)
	for n := len(names) - 1; n > 0; n-- {
		if line := clean.Text(strings.Join(names[:n], ask.TraceSep) + fittedTail(true, cut)); clean.Width(line) <= room {
			return line
		}
	}
	return clean.Middle(clean.Text(names[0]+fittedTail(len(names) > 1, cut)), room)
}

// stepNames are the steps' names as the shared rendering names them, cleaned for the terminal.
func stepNames(steps []api.TraceStep) []string {
	names := make([]string, len(steps))
	for i, s := range steps {
		names[i] = string(clean.Text(ask.StepName(s)))
	}
	return names
}

// fittedTail closes a fitted line after its last shown step. A line that leaves steps out ends
// in stepsLeftOut, with the cut mark's word when the kernel also cut the chain (the two
// ellipses are one): that is the line of the loop above, and the shortened first step of a
// chain with more steps. The cut mark itself closes a line that shows every step, the one
// step shortened inside its name (6.3).
func fittedTail(leftOut, cut bool) string {
	switch {
	case leftOut && cut:
		return stepsLeftOut + " cut"
	case leftOut:
		return stepsLeftOut
	case cut:
		return ask.TraceCutMark
	}
	return ""
}
