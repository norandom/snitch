// origin.go names a connection row's program (Req 5.2, 5.3) and holds the marks of the origins
// a row can carry. The naming rule itself lives once, in internal/ask (Label), where the tray's
// notes read it too; this package's Label is its sanitised delegation. The daemon's wire name
// "unknown" (a program outside the rules file) is never shown: a row is titled by its
// configured name, else by its executable's path, else by the label unidentified with the row's
// process name. A row the daemon made without an event (it looked the socket's owner up instead
// of seeing it connect) carries its origin.
//
// Fail-safe implications: none on kernel egress. Pure functions over the daemon's strings;
// everything returned is sanitised through internal/clean.
package table

import (
	"cmp"
	"slices"
	"strconv"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/clean"
)

// Label returns the name a row's program is shown by, by the one naming rule of internal/ask
// (its configured name, else its executable's path, else unidentified with the process name
// comm in parentheses when the row carries one), sanitised for the terminal. Sanitising the
// whole label replaces exactly the runes its parts would have had replaced one by one.
func Label(program, path, comm string) clean.Safe {
	return clean.Text(ask.Label(program, path, comm))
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

// leafID is an address row's id: its key's parts, and its executable when the row has one, so
// two executables' rows of one title are two rows and a row without the fact keeps its old id.
func leafID(k Key) RowID {
	parts := []string{k.Who, k.Addr, k.Proto, strconv.Itoa(int(k.Port)), k.Origin}
	if k.Exe != "" {
		parts = append(parts, k.Exe)
	}
	return tupleID("A", parts...)
}

// leafTitles are the titles of the address rows of one parent, and which of them are numbered.
// Rows that would read the same (two executables outside the rules file that report one path to
// one destination, which the daemon keeps apart by their executable) end in " #1", " #2" and so
// on, in the string order of their executables' identities (Entry.Exe), so a redraw keeps each
// number on its row while the same rows are listed. The number only tells the rows apart: it
// says nothing of which executable is older or genuine, and a process can pick a filesystem
// whose identity sorts first. A title no other row has is unchanged. The number comes last,
// where a cut in the middle of a long title keeps it.
func leafTitles(leaves []leaf) ([]clean.Safe, []bool) {
	titles, numbered := make([]clean.Safe, len(leaves)), make([]bool, len(leaves))
	same := map[clean.Safe][]int{}
	for i, lf := range leaves {
		titles[i] = leafTitle(lf)
		same[titles[i]] = append(same[titles[i]], i)
	}
	for _, idx := range same {
		if len(idx) < 2 {
			continue
		}
		slices.SortFunc(idx, func(a, b int) int { return cmp.Compare(leaves[a].key.Exe, leaves[b].key.Exe) })
		for n, i := range idx {
			titles[i], numbered[i] = clean.Join(titles[i], clean.Text(" #"+strconv.Itoa(n+1))), true
		}
	}
	return titles, numbered
}
