// exe.go names a numbered address row's executable in the overview's detail pane. Two
// executables outside the rules file that report one path to one destination are two rows whose
// titles end in " #1", " #2" (table.leafTitles); the number tells them apart on screen, the
// executable's identity (api.Entry.Exe, as the daemon sent it) says which is which.
//
// Fail-safe implications: none on kernel egress. Display only: nothing here sends a request.
package tui

import (
	"slices"

	"github.com/norandom/snitch/internal/clean"
	"github.com/norandom/snitch/internal/table"
)

// exePane puts the identity of a numbered address row's executable at the end of the remote or
// the traffic line of its detail pane, whichever first has room for it whole, else on the
// pane's last line when that line is free and the identity fits it whole. No line is cut or
// moved for it, so the mode, rule and trace lines stay as they are; when no line has room the
// pane does not show it (`snitch api` does). Other rows' panes are unchanged.
func exePane(m Model, row table.Row, lines []Line) []Line {
	if !row.Numbered || len(row.Keys) != 1 || row.Keys[0].Exe == "" || len(lines) != 7 {
		return lines
	}
	id, w := clean.Text(row.Keys[0].Exe), max(minWidth, m.size.W)
	tag := clean.Join(clean.Const("  exe "), id)
	out := slices.Clone(lines)
	for _, i := range []int{2, 3} {
		if lineWidth(out[i])+clean.Width(tag) <= w {
			out[i] = append(slices.Clone(out[i]), Span{Text: tag, Style: Plain})
			return out
		}
	}
	if last := clean.Join(clean.Const(" exe       "), id); lineWidth(out[6]) == 0 && clean.Width(last) <= w {
		out[6] = Line{{Text: last, Style: Plain}}
		return out
	}
	return lines
}
