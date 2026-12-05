package table

import (
	"slices"
	"testing"

	"github.com/norandom/snitch/internal/api"
)

// exe_test.go: the clients' side of the executable in the daemon's row key (api.Entry.Exe). Two
// executables that report one path to one destination are two rows here too, told apart by a
// number after the title; a row without the fact keeps its key, id and title.

// forged is the shared-row forgery as the daemon now serves it: the carrier's transport and a
// forger's ordinary row to the same peer under the same path, and the carrier's control plane.
func forged() []api.Entry {
	row := func(exe string, bytes uint64, class string) api.Entry {
		return api.Entry{Program: "unknown", Path: "/usr/sbin/tailscaled", Addr: "203.0.113.9", Port: 41641, Protocol: "udp",
			BytesSent: bytes, LastSeen: "2026-12-05T10:00:00Z", Verdict: "allow-monitor", Tunnel: class, Exe: exe}
	}
	control := api.Entry{Program: "unknown", Path: "/usr/sbin/tailscaled", Addr: "198.51.100.9", Port: 443, Protocol: "tcp",
		BytesSent: 30, LastSeen: "2026-12-05T09:59:00Z", Verdict: "allow-monitor", Exe: "0:31:1201"}
	return []api.Entry{row("0:31:1201", 1024, api.TunnelTransport), row("0:44:77", 500, ""), control}
}

// The store keeps both rows from a snapshot and from a summary; a row of a daemon without the fact
// has the key it had.
func TestStoreKeepsTwoExecutablesOfOnePath(t *testing.T) {
	es := forged()
	if s := (Store{}).Replace(es); s.Len() != 3 {
		t.Fatalf("a snapshot's rows: %d, want 3", s.Len())
	}
	if s := (Store{}).Upsert(es[:1]).Upsert(es[1:2]); s.Len() != 2 {
		t.Fatalf("two summaries' rows: %d, want 2", s.Len())
	}
	old := es[0]
	old.Exe = ""
	if got := KeyOf(old); got != (Key{Who: "/usr/sbin/tailscaled", Addr: "203.0.113.9", Proto: "udp", Port: 41641}) {
		t.Fatalf("a row without the fact: %+v", got)
	}
}

// The totals: the forger's bytes count as ordinary, the carrier's as transport, each once.
func TestForgersBytesCountAsOrdinary(t *testing.T) {
	s := (Store{}).Replace(forged())
	if bytes, _, progs := totalOf(Counted(s, false)); bytes != 530 || progs != 1 {
		t.Fatalf("without transport: %d bytes of %d programs, want 530 of 1", bytes, progs)
	}
	if bytes, _, _ := totalOf(Counted(s, true)); bytes != 1554 {
		t.Fatalf("with transport: %d bytes, want 1554", bytes)
	}
	if c := TransportIn(s); c.Rows != 1 || c.Bytes != 1024 {
		t.Fatalf("the transport: %+v", c)
	}
}

// Two address rows of one title are two rows, numbered by their executables in the order of the
// fact, so a redraw keeps each number on its row; a row whose title is its own gets no number.
func TestRowsOfOneTitleAreNumbered(t *testing.T) {
	s := (Store{}).Replace(forged())
	rows := Rows(s, Rules{}, View{Open: allOpen(s)})
	var titles []string
	ids := map[RowID]bool{}
	for _, r := range rows {
		if r.Level == Address {
			titles = append(titles, string(r.Title))
			ids[r.ID] = true
		}
	}
	slices.Sort(titles)
	want := []string{"203.0.113.9:41641 udp #1", "203.0.113.9:41641 udp #2", "198.51.100.9:443 tcp"}
	slices.Sort(want)
	if !slices.Equal(titles, want) || len(ids) != 3 {
		t.Fatalf("address rows %q (%d ids), want %q", titles, len(ids), want)
	}
	first := mustRow(t, rows, Address, "203.0.113.9:41641 udp #1")
	if len(first.Keys) != 1 || first.Keys[0].Exe != "0:31:1201" || first.Sent != 1024 || !first.Numbered {
		t.Fatalf("#1 is the carrier's row, the first executable in order, and numbered: %+v", first)
	}
	if mustRow(t, rows, Address, "198.51.100.9:443 tcp").Numbered {
		t.Fatal("a row whose title is its own is not numbered")
	}
}

// A row without the fact keeps the id it had: the leaf id gains the executable only when it has one.
func TestLeafIDsOfRowsWithoutTheFactAreUnchanged(t *testing.T) {
	k := Key{Who: "/usr/bin/dig", Addr: "2620:fe::fe", Proto: "udp", Port: 53}
	if got, want := leafID(k), tupleID("A", k.Who, k.Addr, k.Proto, "53", ""); got != want {
		t.Fatalf("leaf id %q, want %q", got, want)
	}
	k.Exe = "0:1:2"
	if leafID(k) == tupleID("A", k.Who, k.Addr, k.Proto, "53", "") {
		t.Fatal("a row with an executable has its own id")
	}
}

// Two rows of one destination seen at the same second order by their executables, so the row
// above them shows one verdict from one redraw to the next, whatever order the store yields.
func TestEqualRowsOrderByTheirExecutable(t *testing.T) {
	es := forged()[:2]
	es[0].LastSeen, es[1].Verdict = es[1].LastSeen, "deny-default"
	for i := range 64 {
		s := (Store{}).Replace([]api.Entry{es[i%2], es[1-i%2]})
		mid := mustRow(t, Rows(s, Rules{}, View{Open: allOpen(s)}), Group, "IP Addresses")
		if mid.Verdict != "allow-monitor" || mid.Keys[0].Exe != "0:31:1201" {
			t.Fatalf("round %d: the group shows %q first from %+v, want the first executable's", i, mid.Verdict, mid.Keys[0])
		}
	}
}

// A number stays on its row while the same executables are listed, whichever was active last:
// here the second executable in order is the most recent, then the first one is. The number only
// tells the rows apart; it says nothing of which executable is the older or the genuine one.
func TestRowNumbersDoNotFollowActivity(t *testing.T) {
	es := forged()[:2]
	for _, recent := range []int{1, 0} {
		es[recent].LastSeen, es[1-recent].LastSeen = "2026-12-05T10:00:09Z", "2026-12-05T10:00:01Z"
		s := (Store{}).Replace(es)
		rows := Rows(s, Rules{}, View{Open: allOpen(s)})
		for exe, title := range map[string]string{"0:31:1201": "203.0.113.9:41641 udp #1", "0:44:77": "203.0.113.9:41641 udp #2"} {
			if r := mustRow(t, rows, Address, title); r.Keys[0].Exe != exe {
				t.Fatalf("row %d most recent: %q is %s's, want %s's", recent, title, r.Keys[0].Exe, exe)
			}
		}
	}
}
