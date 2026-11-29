// origin.go names the program of the detail pane by the one naming rule the tree, the egress
// graph and this package share (internal/table: a configured name, else the executable's path,
// else unidentified with the process name), and explains a row the daemon made without an
// event. The daemon's wire name for a program outside the rules file is never shown.
//
// Fail-safe implications: none on kernel egress. A read over the store; nothing is written.
package tui

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/clean"
	"github.com/norandom/snitch/internal/table"
)

const (
	programLabel = " program   "
	// programMarks is the width of the two marks the program line of a program outside the
	// rules file ends with, gaps included: "  [undeclared]  [writable dir]".
	programMarks = 30
)

// detailLines are the two lines of the detail pane that depend on what the daemon knows
// about the selected row: the program line, and the line that stands in for the remote line
// of a row made without an event (empty for every other row, which has a remote end to show).
type detailLines struct {
	program clean.Safe
	origin  clean.Safe
}

// detailOf returns the detail pane's program line for row and, for a row the daemon made
// without an event, the line that explains its origin. Both read the row's most recent entry
// (table lists a row's keys most recent first); a row without keys, or whose entry the store
// no longer holds between a snapshot and the next rebuild, is described from its key, so the
// pane never blanks while the rows catch up.
func detailOf(m Model, row table.Row) detailLines {
	e := rowEntry(m, row)
	d := detailLines{program: programLine(e, m.size.W)}
	if row.Level == table.Address {
		d.origin = originLine(e)
	}
	return d
}

// originOr is the pane's third line: the origin line of a row that has one, else the remote
// line the caller built.
func (d detailLines) originOr(remote Line) Line {
	if d.origin == "" {
		return remote
	}
	return Line{{Text: d.origin, Style: Plain}}
}

// rowEntry returns the entry behind row's most recent key, or the entry its key describes
// when the store no longer holds it: a key names the program, or the path of a program
// without a name, and carries the row's origin.
func rowEntry(m Model, row table.Row) api.Entry {
	if len(row.Keys) == 0 {
		return api.Entry{}
	}
	k := row.Keys[0]
	if e, ok := m.store.Get(k); ok {
		return e
	}
	if strings.HasPrefix(k.Who, "/") {
		return api.Entry{Program: ask.Unknown, Path: k.Who, Origin: k.Origin}
	}
	return api.Entry{Program: k.Who, Origin: k.Origin}
}

// programLine is the detail pane's program line: the program's name and its executable's
// path. A program outside the rules file is named by its base name and keeps the full path
// in the path column, so the path is printed once and the marks after the line stay visible
// at 80 columns; when the two columns do not fit, the base name yields and the path stays.
// A row without a path shows a dash: no executable is known for it.
func programLine(e api.Entry, w int) clean.Safe {
	name, path := clean.Text(e.Program), pathOrDash(e.Path)
	if e.Program == "" || e.Program == ask.Unknown {
		name = table.Label("", "", e.Comm)
		if e.Path != "" {
			name = fitName(clean.Text(filepath.Base(e.Path)), path, w)
		}
	}
	return clean.Text(fmt.Sprintf(programLabel+"%s  %s", name, path))
}

func pathOrDash(path string) clean.Safe {
	if path == "" {
		return clean.Const("-")
	}
	return clean.Path(path)
}

// fitName shortens name in the middle so that it and path fit on the program line at w
// columns beside the marks. The path is never shortened.
func fitName(name, path clean.Safe, w int) clean.Safe {
	room := w - len(programLabel) - 2 - programMarks - clean.Width(path)
	return clean.Middle(name, max(1, room))
}

// originLine stands in for the remote line of a row made without an event: the daemon booked
// its bytes by looking the socket's owner up, so no destination was recorded for it.
func originLine(e api.Entry) clean.Safe {
	switch e.Origin {
	case api.OriginInbound:
		return clean.Const(" origin    inbound: bytes of a connection a peer opened to this program")
	case api.OriginEarlier:
		return clean.Const(" origin    earlier: bytes of a socket that existed before the daemon started")
	}
	return ""
}
