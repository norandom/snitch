package popup

import (
	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/table"
)

// Covered tests the address as well as the name. A block names only the address.
func Covered(q ask.Question, r table.Rules) bool {
	k := table.Key{Who: q.Key.Who, Addr: q.Event.Addr, Proto: q.Key.Proto, Port: q.Key.Port}
	return table.Cover(r, k, q.Event.Name, table.Address).Found
}

// Oldest selects the earliest still undecided row. Pending with a key restricts the search.
func Oldest(entries []api.Entry, r table.Rules, scope ask.Scope) (ask.Question, api.Entry, bool) {
	return pending(entries, r, scope, nil)
}

// Pending takes only facts from the daemon. A key from the command line can select
// a question but cannot supply a path, destination or verdict for a write.
func Pending(entries []api.Entry, r table.Rules, scope ask.Scope, key ask.Key) (ask.Question, api.Entry, bool) {
	return pending(entries, r, scope, &key)
}

func pending(entries []api.Entry, r table.Rules, scope ask.Scope, key *ask.Key) (ask.Question, api.Entry, bool) {
	var best ask.Question
	var row api.Entry
	found := false
	for _, e := range entries {
		// api.stamp encodes UTC seconds in RFC3339, so string order is chronological.
		if found && e.FirstSeen >= row.FirstSeen {
			continue
		}
		ev := api.Event{Program: e.Program, Path: e.Path, Comm: e.Comm, Addr: e.Addr, Name: e.Name, Port: e.Port, Protocol: e.Protocol, Verdict: e.Verdict, Tunnel: e.Tunnel, Trace: e.Trace, TraceCut: e.TraceCut}
		q, ok := ask.From(ev, scope)
		if !ok || (key != nil && *key != q.Key) || Covered(q, r) {
			continue
		}
		best, row, found = q, e, true
	}
	return best, row, found
}
