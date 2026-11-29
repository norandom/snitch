package table

import (
	"slices"
	"strings"
	"testing"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/clean"
)

// originEntries is one snapshot of every kind of row the daemon of 2.2+ serves: a program's
// inbound and earlier rows (no destination), a path-named row, a row the kernel could not
// name (no path, a process name) and the unresolved bucket.
func originEntries() []api.Entry {
	return []api.Entry{
		{Program: "sshd", Path: "/usr/sbin/sshd", Origin: api.OriginInbound, BytesSent: 8000, Rate: 80, LastSeen: "2026-11-29T12:00:10Z", Verdict: "allow-monitor"},
		{Program: "sshd", Path: "/usr/sbin/sshd", Origin: api.OriginEarlier, BytesSent: 4000, Rate: 40, LastSeen: "2026-11-29T12:00:05Z", Verdict: "allow-monitor"},
		{Program: ask.Unknown, Path: "/opt/bin/tool", Addr: "9.9.9.9", Port: 53, Protocol: "udp", BytesSent: 700, Rate: 7, LastSeen: "2026-11-29T12:00:01Z", Verdict: "allow-monitor"},
		{Program: ask.Unknown, Comm: "curl", Addr: "9.9.9.9", Port: 443, Protocol: "tcp", AllowCount: 1, BytesSent: 500, LastSeen: "2026-11-29T12:00:20Z", Verdict: "allow-monitor"},
		{Program: ask.Unknown, Origin: api.OriginUnresolved, BytesSent: 9216, LastSeen: "2026-11-29T12:00:00Z"},
	}
}

func titlesOf(rows []Row) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = string(r.Title)
	}
	return out
}

func TestLabelNamesByNamePathOrUnidentified(t *testing.T) {
	for _, tc := range []struct{ program, path, comm, want string }{
		{"curl", "/usr/bin/curl", "", "curl"},
		{"curl", "", "x", "curl"},
		{ask.Unknown, "/usr/bin/dig", "", "/usr/bin/dig"},
		{"", "/usr/bin/dig", "", "/usr/bin/dig"},
		{ask.Unknown, "", "", "unidentified"},
		{"", "", "", "unidentified"},
		{ask.Unknown, "", "curl", "unidentified (curl)"},
		{"", "", "curl\x1b\n", "unidentified (curl··)"},
	} {
		if got := string(Label(tc.program, tc.path, tc.comm)); got != tc.want {
			t.Errorf("Label(%q, %q, %q) = %q, want %q", tc.program, tc.path, tc.comm, got, tc.want)
		}
	}
}

func TestMarkIsOnlyForBoundOwners(t *testing.T) {
	for origin, want := range map[string]string{
		api.OriginInbound: "[inbound]", api.OriginEarlier: "[earlier]",
		api.OriginUnresolved: "", "": "", "later": "",
	} {
		if got := string(Mark(origin)); got != want {
			t.Errorf("Mark(%q) = %q, want %q", origin, got, want)
		}
	}
}

func TestSenderAppendsTheMark(t *testing.T) {
	for _, tc := range []struct {
		entry api.Entry
		want  string
	}{
		{api.Entry{Program: "sshd"}, "sshd"},
		{api.Entry{Program: ask.Unknown, Path: "/opt/bin/tool"}, "/opt/bin/tool"},
		{api.Entry{Program: ask.Unknown, Comm: "curl"}, "unidentified (curl)"},
		{api.Entry{Program: "sshd", Origin: api.OriginInbound}, "sshd [inbound]"},
		{api.Entry{Program: ask.Unknown, Path: "/opt/bin/tool", Origin: api.OriginEarlier}, "/opt/bin/tool [earlier]"},
		{api.Entry{Program: ask.Unknown, Origin: api.OriginUnresolved}, "unidentified"},
	} {
		if got := string(Sender(tc.entry)); got != tc.want {
			t.Errorf("Sender(%+v) = %q, want %q", tc.entry, got, tc.want)
		}
	}
}

func TestStoreKeepsAProgramsInboundAndEarlierRowsApart(t *testing.T) {
	inbound := api.Entry{Program: "sshd", Path: "/usr/sbin/sshd", Origin: api.OriginInbound, BytesSent: 323}
	earlier := api.Entry{Program: "sshd", Path: "/usr/sbin/sshd", Origin: api.OriginEarlier, BytesSent: 100}
	s := (Store{}).Replace([]api.Entry{inbound})
	s = s.Upsert([]api.Entry{earlier})
	s = s.Upsert([]api.Entry{inbound}) // the summary repeats the inbound row: it updates that row only
	if s.Len() != 2 {
		t.Fatalf("store Len = %d, want 2 (inbound and earlier are two rows)", s.Len())
	}
	if got, ok := s.Get(KeyOf(inbound)); !ok || got.BytesSent != 323 || got.Origin != api.OriginInbound {
		t.Fatalf("inbound row = %+v ok=%v", got, ok)
	}
	if got, ok := s.Get(KeyOf(earlier)); !ok || got.BytesSent != 100 {
		t.Fatalf("earlier row = %+v ok=%v", got, ok)
	}
	if KeyOf(inbound).Origin != api.OriginInbound || KeyOf(earlier).Origin != api.OriginEarlier {
		t.Fatalf("keys carry no origin: %+v / %+v", KeyOf(inbound), KeyOf(earlier))
	}
}

func TestStoreBucketKeyCarriesTheUnresolvedOrigin(t *testing.T) {
	unresolved := api.Entry{Program: ask.Unknown, Origin: api.OriginUnresolved, BytesSent: 9216}
	legacy := api.Entry{Program: ask.Unknown, BytesSent: 9216}
	if got, want := KeyOf(unresolved), (Key{Who: ask.Unknown, Origin: api.OriginUnresolved}); got != want {
		t.Fatalf("KeyOf(unresolved) = %+v, want %+v", got, want)
	}
	if got, want := KeyOf(legacy), (Key{Who: ask.Unknown}); got != want {
		t.Fatalf("KeyOf(legacy bucket) = %+v, want %+v", got, want)
	}
}

func TestRowsOriginLeavesAreMarkedAndApart(t *testing.T) {
	s := (Store{}).Replace(originEntries())
	rows := Rows(s, Rules{}, View{Open: allOpen(s), Sort: Sort{ByName: true}})
	want := []string{
		"/opt/bin/tool", "IP Addresses", "9.9.9.9:53 udp",
		"sshd", "IP Addresses", "[earlier]", "[inbound]",
		"unidentified", "unidentified (curl)", "IP Addresses", "9.9.9.9:443 tcp",
	}
	if got := titlesOf(rows); !slices.Equal(got, want) {
		t.Fatalf("rows = %v, want %v", got, want)
	}
	assertShape(t, rows[3], 0, "", true, true)
	if rows[3].Sent != 12000 || rows[3].Rate != 120 || len(rows[3].Keys) != 2 {
		t.Fatalf("sshd sums = sent:%d rate:%v keys:%d, want 12000/120/2", rows[3].Sent, rows[3].Rate, len(rows[3].Keys))
	}
	assertOriginLeaf(t, rows[5], rows[4].ID, "[earlier]", 4000)
	assertOriginLeaf(t, rows[6], rows[4].ID, "[inbound]", 8000)
	if rows[5].ID == rows[6].ID || !strings.HasPrefix(string(rows[5].ID), "A:") {
		t.Fatalf("origin leaves share an ID or lost the address prefix: %q / %q", rows[5].ID, rows[6].ID)
	}
}

func assertOriginLeaf(t *testing.T, row Row, parent RowID, title string, sent uint64) {
	t.Helper()
	assertShape(t, row, 2, parent, false, false)
	if string(row.Title) != title || row.Sent != sent || len(row.Keys) != 1 || row.Keys[0].Who != "sshd" {
		t.Fatalf("leaf = %q sent:%d keys:%+v, want %q %d and sshd's key", row.Title, row.Sent, row.Keys, title, sent)
	}
}

func TestRowsBucketIsTitledUnidentifiedAndLocked(t *testing.T) {
	s := (Store{}).Replace([]api.Entry{{Program: ask.Unknown, Origin: api.OriginUnresolved, BytesSent: 256, LastSeen: "2026-11-29T12:00:00Z"}})
	row := Rows(s, Rules{}, View{})[0]
	if row.Level != Bucket || row.Title != clean.Text(ask.Unidentified) || row.HasKids || row.Open || row.Sent != 256 {
		t.Fatalf("bucket = %+v", row)
	}
	if row.ID != RowID("B:"+ask.Unidentified) {
		t.Fatalf("bucket ID = %q, want B:%s", row.ID, ask.Unidentified)
	}
	if opened := Rows(s, Rules{}, View{Open: map[RowID]bool{row.ID: true}}); len(opened) != 1 || opened[0].Open {
		t.Fatalf("the bucket opened: %+v", opened)
	}
}

func TestRowsBucketOfADaemonWithoutOriginsIsTitledUnidentified(t *testing.T) {
	legacy := Rows((Store{}).Replace([]api.Entry{{Program: ask.Unknown, BytesSent: 5}}), Rules{}, View{})[0]
	if legacy.Title != clean.Text(ask.Unidentified) || legacy.Level != Bucket {
		t.Fatalf("a daemon without origins shows its bucket as %+v", legacy)
	}
}

func TestRowsUnidentifiedProgramShowsItsLatestProcessName(t *testing.T) {
	dig := api.Entry{Program: ask.Unknown, Comm: "dig", Addr: "8.8.8.8", Port: 53, Protocol: "udp", BytesSent: 300, LastSeen: "2026-11-29T12:00:05Z"}
	curl := api.Entry{Program: ask.Unknown, Comm: "curl", Addr: "9.9.9.9", Port: 443, Protocol: "tcp", BytesSent: 500, LastSeen: "2026-11-29T12:00:20Z"}
	s := (Store{}).Replace([]api.Entry{dig, curl})
	both := Rows(s, Rules{}, View{})
	if len(both) != 1 || both[0].Level != Program || both[0].Title != clean.Text("unidentified (curl)") ||
		!both[0].HasKids || both[0].Sent != 800 || len(both[0].Keys) != 2 {
		t.Fatalf("program of two unnamed rows = %+v", both)
	}
	open := Rows(s, Rules{}, View{Open: allOpen(s), Sort: Sort{ByName: true}})
	if got, want := titlesOf(open), []string{"unidentified (curl)", "IP Addresses", "8.8.8.8:53 udp", "9.9.9.9:443 tcp"}; !slices.Equal(got, want) {
		t.Fatalf("opened = %v, want %v", got, want)
	}
	one := Rows((Store{}).Replace([]api.Entry{dig}), Rules{}, View{})
	if one[0].Title != clean.Text("unidentified (dig)") {
		t.Fatalf("one unnamed row titled %q", one[0].Title)
	}
}

func TestRowsNeverTitleARowUnknown(t *testing.T) {
	s := (Store{}).Replace(append(fixtureEntries(), originEntries()...))
	for _, open := range []map[RowID]bool{nil, allOpen(s)} {
		for _, r := range Rows(s, Rules{}, View{Open: open}) {
			if string(r.Title) == ask.Unknown {
				t.Errorf("row %q (level %d) is titled unknown", r.ID, r.Level)
			}
		}
	}
	for _, e := range originEntries() {
		if string(Sender(e)) == ask.Unknown {
			t.Errorf("sender of %+v is titled unknown", e)
		}
	}
}

func TestRowsSearchFindsPathsProcessNamesAndMarks(t *testing.T) {
	s := (Store{}).Replace(originEntries())
	open, rank := allOpen(s), Rank(s)
	for query, want := range map[string][]string{
		"INBOUND":        {"sshd", "IP Addresses", "[inbound]"},
		"unidentified":   {"unidentified (curl)", "IP Addresses", "9.9.9.9:443 tcp", "unidentified"},
		"CURL":           {"unidentified (curl)", "IP Addresses", "9.9.9.9:443 tcp"},
		"/opt/bin/tool":  {"/opt/bin/tool", "IP Addresses", "9.9.9.9:53 udp"},
		"9.9.9.9:53 udp": {"/opt/bin/tool", "IP Addresses", "9.9.9.9:53 udp"},
	} {
		got := Rows(s, Rules{}, View{Open: open, Sort: Sort{Rank: rank}, Search: query})
		assertOrderAndMarks(t, got, want, make([]bool, len(want)))
	}
}

func TestRowsPlanRefusesAnOriginLeafAndBlocksItsProgram(t *testing.T) {
	s := (Store{}).Replace(originEntries())
	rows := Rows(s, Rules{}, View{Open: allOpen(s), Sort: Sort{ByName: true}})
	if p := MakePlan(rows[6], s, Rules{}, planTime); len(p.Requests) != 0 || p.Refusal != clean.Const("no rule can name it") {
		t.Fatalf("x on [inbound] = %+v, want a refusal and no request", p)
	}
	if p := MakePlan(rows[3], s, Rules{}, planTime); len(p.Requests) != 2 || p.Requests[0].Program != "sshd" || p.Requests[0].To != "0.0.0.0/0" {
		t.Fatalf("x on sshd = %+v, want the program's two deny rules", p)
	}
}

func TestFlowsGiveRowsMadeWithoutAnEventTheirOwnMarkedSource(t *testing.T) {
	s := (Store{}).Replace([]api.Entry{
		{Program: "sshd", Path: "/usr/sbin/sshd", Addr: "10.0.0.5", Port: 22, Protocol: "tcp", BytesSent: 100, Rate: 1},
		{Program: "sshd", Path: "/usr/sbin/sshd", Origin: api.OriginInbound, BytesSent: 8000, Rate: 80},
		{Program: "sshd", Path: "/usr/sbin/sshd", Origin: api.OriginEarlier, BytesSent: 4000, Rate: 40},
		{Program: ask.Unknown, Path: "/opt/bin/tool", Origin: api.OriginEarlier, BytesSent: 70},
		{Program: ask.Unknown, Comm: "curl", Addr: "9.9.9.9", Port: 443, Protocol: "tcp", BytesSent: 500},
		{Program: ask.Unknown, Origin: api.OriginUnresolved, BytesSent: 999999, Rate: 99},
		{Program: "silent", Addr: "10.0.0.9", Port: 443, Protocol: "tcp", BytesSent: 0},
	})
	flows := Flows(s, 10, 5)
	want := []string{"sshd [inbound]", "sshd [earlier]", "unidentified (curl)", "sshd", "/opt/bin/tool [earlier]"}
	if got := senderTitles(flows); !slices.Equal(got, want) {
		t.Fatalf("senders = %v, want %v", got, want)
	}
	assertFlowHead(t, flows[0], "sshd [inbound]", 8000, 80)
	if len(flows[0].Dests) != 0 || flows[0].More != 0 || flows[0].MoreBytes != 0 {
		t.Fatalf("a row without an event got destinations: %+v", flows[0])
	}
	assertFlowHead(t, flows[3], "sshd", 100, 1)
	if len(flows[3].Dests) != 1 || flows[3].Dests[0] != (Dest{Name: clean.Const("10.0.0.5"), Bytes: 100}) {
		t.Fatalf("sshd's own destinations = %+v", flows[3].Dests)
	}
	if top := Flows(s, 2, 5); len(top) != 2 || string(top[0].Sender) != "sshd [inbound]" || string(top[1].Sender) != "sshd [earlier]" {
		t.Fatalf("top 2 = %v", senderTitles(top))
	}
}

func TestProgramsCountsProgramsNotSources(t *testing.T) {
	s := (Store{}).Replace([]api.Entry{
		{Program: "sshd", Path: "/usr/sbin/sshd", Addr: "10.0.0.5", Port: 22, Protocol: "tcp", BytesSent: 100},
		{Program: "sshd", Path: "/usr/sbin/sshd", Origin: api.OriginInbound, BytesSent: 8000},
		{Program: "sshd", Path: "/usr/sbin/sshd", Origin: api.OriginEarlier, BytesSent: 4000},
		{Program: "curl", Path: "/usr/bin/curl", Addr: "1.1.1.1", Port: 443, Protocol: "tcp", BytesSent: 50},
		{Program: ask.Unknown, Origin: api.OriginUnresolved, BytesSent: 999999},
		{Program: "silent", Addr: "10.0.0.9", Port: 443, Protocol: "tcp", BytesSent: 0},
	})
	if got := Programs(s); got != 2 {
		t.Fatalf("Programs = %d, want 2 (sshd and curl; the bucket is nobody's)", got)
	}
	if got := Programs((Store{}).Replace([]api.Entry{
		{Program: "only", Path: "/bin/only", Origin: api.OriginEarlier, BytesSent: 5},
	})); got != 1 {
		t.Fatalf("a program known only by its earlier row: Programs = %d, want 1", got)
	}
	if got := Programs(Store{}); got != 0 {
		t.Fatalf("empty store Programs = %d, want 0", got)
	}
}

func senderTitles(flows []Flow) []string {
	out := make([]string, len(flows))
	for i, f := range flows {
		out[i] = string(f.Sender)
	}
	return out
}

func TestRowsProgramDenyMarksTheProgramAndItsAddressesNotItsMarkedRows(t *testing.T) {
	s := (Store{}).Replace([]api.Entry{
		{Program: "sshd", Path: "/usr/sbin/sshd", Addr: "9.9.9.9", Name: "ssh.example", Port: 22, Protocol: "tcp", LastSeen: "2026-11-29T12:00:30Z"},
		{Program: "sshd", Path: "/usr/sbin/sshd", Origin: api.OriginInbound, BytesSent: 8000, LastSeen: "2026-11-29T12:00:20Z"},
		{Program: "sshd", Path: "/usr/sbin/sshd", Origin: api.OriginEarlier, BytesSent: 4000, LastSeen: "2026-11-29T12:00:10Z"},
	})
	rules := Rules{Views: []api.RuleView{{Id: 1, Program: "sshd", To: "0.0.0.0/0", Verdict: "deny"}, {Id: 2, Program: "sshd", To: "::/0", Verdict: "deny"}}}
	rows := Rows(s, rules, View{Open: allOpen(s), Sort: Sort{ByName: true}})
	// A rule has no destination to match for a row without one, so the marked rows and their
	// group stay unmarked while the program and its address row are marked.
	assertOrderAndMarks(t, rows, []string{"sshd", "IP Addresses", "[earlier]", "[inbound]", "ssh.example", "9.9.9.9:22 tcp"},
		[]bool{true, false, false, false, true, true})
}
