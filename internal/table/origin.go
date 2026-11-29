// origin.go holds the one naming rule of a connection row (Req 5.2, 5.3) and the marks of the
// origins a row can carry. The daemon's wire name "unknown" (a program outside the rules file)
// is never shown: a row is titled by its configured name, else by its executable's path, else
// by the label unidentified with the row's process name. A row the daemon made without an
// event (it looked the socket's owner up instead of seeing it connect) carries its origin.
//
// Fail-safe implications: none on kernel egress. Pure functions over the daemon's strings;
// everything returned is sanitised through internal/clean.
package table

import (
	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/clean"
)

// Label returns the name a row's program is shown by: its configured name when it has one,
// else its executable's path, else unidentified with the process name comm in parentheses
// when the row carries one.
func Label(program, path, comm string) clean.Safe {
	if program != "" && program != ask.Unknown {
		return clean.Text(program)
	}
	if path != "" {
		return clean.Path(path)
	}
	return withComm(comm)
}

// withComm returns the unidentified label, with the sanitised process name when there is one.
func withComm(comm string) clean.Safe {
	if comm == "" {
		return clean.Text(ask.Unidentified)
	}
	return clean.Join(clean.Text(ask.Unidentified), clean.Const(" ("), clean.Text(comm), clean.Const(")"))
}

// Mark returns the origin mark of a row made without an event, "[inbound]" or "[earlier]",
// distinguishable without colour. An event's row and the unresolved bucket get none.
func Mark(origin string) clean.Safe {
	switch origin {
	case api.OriginInbound:
		return clean.Const("[inbound]")
	case api.OriginEarlier:
		return clean.Const("[earlier]")
	}
	return ""
}

// Sender returns the egress graph's source label of an entry: its program's name and, for a
// row made without an event, the origin mark after it.
func Sender(e api.Entry) clean.Safe {
	label := Label(e.Program, e.Path, e.Comm)
	mark := Mark(e.Origin)
	if mark == "" {
		return label
	}
	return clean.Join(label, clean.Const(" "), mark)
}

// markedOrigin returns the origin of a row made without an event and "" for any other row, so
// only such a row is ever told apart from the rest of its program.
func markedOrigin(origin string) string {
	if Mark(origin) != "" {
		return origin
	}
	return ""
}

// groupTitle returns the title of a row that sums leaves sharing one program: the naming rule
// over the most recently active of them, so a program without a path shows the process name
// of its latest row.
func groupTitle(leaves []leaf) clean.Safe {
	newest := leaves[0]
	for _, lf := range leaves[1:] {
		if compareLeaf(lf, newest) < 0 {
			newest = lf
		}
	}
	return Label(newest.entry.Program, newest.entry.Path, newest.entry.Comm)
}

// leafTitle returns the title of an address row: the address with port and protocol or, for a
// row made without an event (it has no address), its origin mark.
func leafTitle(lf leaf) clean.Safe {
	if mark := Mark(lf.key.Origin); mark != "" {
		return mark
	}
	return addrTitle(lf.key)
}
