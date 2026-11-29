package tui

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/clean"
	"github.com/norandom/snitch/internal/client"
	"github.com/norandom/snitch/internal/conf"
	"github.com/norandom/snitch/internal/table"
)

// originFixture is one snapshot of the rows of desktop-split 2.5: a named program, a
// program's inbound and earlier rows, a path-named row, a row without a path (its process
// name instead) and the unresolved bucket.
func originFixture(t0 time.Time) []api.Entry {
	ts := func(d time.Duration) string { return t0.Add(-d).Format(time.RFC3339) }
	return []api.Entry{
		{Program: "curl", Path: "/usr/bin/curl", Addr: "1.1.1.1", Name: "api.example.com", Port: 443, Protocol: "tcp", AllowCount: 12, BytesSent: 4096, Rate: 512, LastSeen: ts(0), LastAllowed: ts(0), Verdict: "allow-rule"},
		{Program: "sshd", Path: "/usr/sbin/sshd", Origin: api.OriginInbound, BytesSent: 8192, Rate: 800, LastSeen: ts(10 * time.Second), Verdict: "allow-monitor"},
		{Program: "sshd", Path: "/usr/sbin/sshd", Origin: api.OriginEarlier, BytesSent: 4096, LastSeen: ts(2 * time.Minute), Verdict: "allow-monitor"},
		{Program: "unknown", Comm: "curl", Addr: "9.9.9.9", Port: 443, Protocol: "tcp", AllowCount: 1, BytesSent: 500, LastSeen: ts(30 * time.Second), LastAllowed: ts(30 * time.Second), Verdict: "allow-monitor"},
		{Program: "unknown", Path: "/opt/bin/tool", Addr: "9.9.9.9", Port: 53, Protocol: "udp", AllowCount: 3, BytesSent: 700, LastSeen: ts(time.Minute), LastAllowed: ts(time.Minute), Verdict: "allow-monitor"},
		{Program: "unknown", Origin: api.OriginUnresolved, BytesSent: 256, LastSeen: ts(5 * time.Minute), Verdict: "allow-monitor"},
	}
}

func originModel(t *testing.T, t0 time.Time, egress bool) Model {
	t.Helper()
	opts := Options{Conf: conf.Default(), Loc: time.UTC, Socket: clean.Const("/run/snitch/snitch.sock"), Egress: egress}
	return overviewModel(t, t0, opts, api.Status{Running: true, Mode: "monitor", Counting: true}, nil, nil, originFixture(t0))
}

// openedOriginModel has sshd's rows open in the overview and the cursor on its [inbound] row.
func openedOriginModel(t *testing.T, t0 time.Time) (Model, []Effect) {
	t.Helper()
	m := originModel(t, t0, false)
	if got, want := rowTitles(m.rows), []string{"curl", "sshd", "unidentified (curl)", "/opt/bin/tool", "unidentified"}; !slices.Equal(got, want) {
		t.Fatalf("top rows = %v, want %v", got, want)
	}
	m, fx := pressKey(m, "down", t0.Add(time.Second))
	assertInspects(t, fx, "/usr/sbin/sshd")
	m, _ = pressKey(m, "enter", t0.Add(2*time.Second))
	m, _ = pressKey(m, "down", t0.Add(3*time.Second))
	m, _ = pressKey(m, "enter", t0.Add(4*time.Second))
	m, fx = pressKey(m, "down", t0.Add(5*time.Second))
	return m, fx
}

func TestOriginOverviewGolden(t *testing.T) {
	t0 := feedTime()
	m, _ := openedOriginModel(t, t0)
	if got, want := rowTitles(m.rows), []string{"curl", "sshd", "IP Addresses", "[inbound]", "[earlier]", "unidentified (curl)", "/opt/bin/tool", "unidentified"}; !slices.Equal(got, want) {
		t.Fatalf("opened rows = %v, want %v", got, want)
	}
	if cur, _ := m.currentRow(); cur.Title != clean.Const("[inbound]") {
		t.Fatalf("cursor on %q, want [inbound]", cur.Title)
	}
	got := flattenScreen(Render(m, t0.Add(5*time.Second)))
	assertContainsAll(t, got, "[inbound]", "[earlier]", "unidentified (curl)", "sshd › IP Addresses › [inbound]")
	assertNoUnknownTitle(t, got)
	assertGolden(t, "origin_overview", got)

	mEnd, fxEnd := pressKey(m, "end", t0.Add(6*time.Second))
	if len(inspectsOf(fxEnd)) != 0 {
		t.Fatalf("the bucket row asked for an inspection: %#v", fxEnd)
	}
	gotEnd := flattenScreen(Render(mEnd, t0.Add(6*time.Second)))
	assertContainsAll(t, gotEnd, "program   unidentified  -  [undeclared]", "[earlier]", "/opt/bin/tool")
	assertNoUnknownTitle(t, gotEnd)
	assertGolden(t, "origin_overview_end", gotEnd)
}

func TestOriginGraphGolden(t *testing.T) {
	t0 := feedTime()
	m, _ := openedOriginModel(t, t0)
	m, _ = pressKey(m, "e", t0.Add(6*time.Second))
	got := flattenScreen(Render(m, t0.Add(6*time.Second)))
	assertContainsAll(t, got, "sshd [inbound]", "sshd [earlier]", "unidentified (curl)", "/opt/bin/tool", "sent by 4 programs")
	assertNoUnknownTitle(t, got)
	assertGolden(t, "origin_graph", got)
}

// assertNoUnknownTitle fails when a line of the screen carries the wire word unknown as a
// whole word: no row may be titled, named or labelled by it (Req 5.4).
func assertNoUnknownTitle(t *testing.T, screen string) {
	t.Helper()
	for i, line := range strings.Split(screen, "\n") {
		if slices.Contains(strings.Fields(line), "unknown") {
			t.Fatalf("line %d titles a row unknown: %q", i+1, line)
		}
	}
}

func TestOriginDetailPaneNamesByPathOrUnidentified(t *testing.T) {
	t0 := feedTime()
	m := originModel(t, t0, false)
	cases := []struct{ key, want string }{
		{"end", " program   unidentified  -  [undeclared]"},
		{"up", " program   tool  /opt/bin/tool  [undeclared]"},
		{"up", " program   unidentified (curl)  -  [undeclared]"},
	}
	at := t0.Add(time.Second)
	for _, tc := range cases {
		at = at.Add(time.Second)
		m, _ = pressKey(m, tc.key, at)
		screen := flattenScreen(Render(m, at))
		assertContainsAll(t, screen, tc.want)
		assertNoUnknownTitle(t, screen)
	}
	if cur, _ := m.currentRow(); cur.Title != clean.Const("unidentified (curl)") {
		t.Fatalf("cursor on %q, want unidentified (curl)", cur.Title)
	}
}

// searchFrom types query into the search line (one key a second, clear of the burst guard)
// and applies it, returning the effects of the applying key.
func searchFrom(m Model, query string, t0 time.Time) (Model, []Effect) {
	m, _ = pressKey(m, "/", t0)
	for i, r := range query {
		at := t0.Add(time.Duration(i+1) * time.Second)
		m, _ = Update(m, Key{Name: string(r), Text: string(r), At: at}, at)
	}
	return pressKey(m, "enter", t0.Add(time.Duration(len(query)+2)*time.Second))
}

func TestOriginSearchFindsPathsProcessNamesAndMarks(t *testing.T) {
	t0 := feedTime()
	for _, tc := range []struct {
		query, inspect string
		want           []string
	}{
		{"/opt/bin/tool", "/opt/bin/tool", []string{"/opt/bin/tool", "IP Addresses", "9.9.9.9:53 udp"}},
		{"inbound", "/usr/sbin/sshd", []string{"sshd", "IP Addresses", "[inbound]"}},
		{"unidentified", "", []string{"unidentified (curl)", "IP Addresses", "9.9.9.9:443 tcp", "unidentified"}},
		{"curl", "", []string{"curl", "api.example.com", "1.1.1.1:443 tcp", "unidentified (curl)", "IP Addresses", "9.9.9.9:443 tcp"}},
	} {
		m := originModel(t, t0, false)
		m, fx := searchFrom(m, tc.query, t0.Add(time.Second))
		if got := rowTitles(m.rows); !slices.Equal(got, tc.want) {
			t.Errorf("search %q rows = %v, want %v", tc.query, got, tc.want)
		}
		if tc.inspect == "" {
			if got := inspectsOf(fx); len(got) != 0 {
				t.Errorf("search %q inspected %v, want nothing", tc.query, got)
			}
			continue
		}
		assertInspects(t, fx, tc.inspect)
	}
}

func TestOriginDeniedLogNamesAnUnidentifiedProgram(t *testing.T) {
	t0 := feedTime()
	m := New(Options{Loc: time.UTC})
	cases := []struct {
		ev   api.Event
		want clean.Safe
	}{
		{api.Event{Comm: "curl", Addr: "9.9.9.9", Port: 443, Protocol: "tcp", Verdict: "deny-default"}, clean.Const("denied unidentified (curl) > 9.9.9.9:443")},
		{api.Event{Addr: "8.8.8.8", Port: 53, Protocol: "udp", Verdict: "deny-rule"}, clean.Const("denied unidentified > 8.8.8.8:53")},
		{api.Event{Program: "unknown", Comm: "curl\x1b", Addr: "8.8.4.4", Port: 53, Protocol: "udp", Verdict: "deny-rule"}, clean.Const("denied unidentified (curl·) > 8.8.4.4:53")},
	}
	for i, tc := range cases {
		at := t0.Add(time.Duration(i+1) * time.Second)
		var fx []Effect
		m, fx = Update(m, client.EventLine{Event: tc.ev}, at)
		assertAppendedLog(t, m, fx, i+1, tc.want)
	}
}

func TestOriginFeedKeepsInboundAndEarlierRowsApart(t *testing.T) {
	t0 := feedTime()
	ts := func(d time.Duration) string { return t0.Add(-d).Format(time.RFC3339) }
	inbound := api.Entry{Program: "sshd", Path: "/usr/sbin/sshd", Origin: api.OriginInbound, BytesSent: 323, Rate: 32, LastSeen: ts(0), Verdict: "allow-monitor"}
	earlier := api.Entry{Program: "sshd", Path: "/usr/sbin/sshd", Origin: api.OriginEarlier, BytesSent: 100, LastSeen: ts(time.Minute), Verdict: "allow-monitor"}
	m := navModelWith(t, t0, Options{}, []api.Entry{inbound})
	m, _ = Update(m, client.SummaryLine{Entries: []api.Entry{earlier}}, t0.Add(time.Second))
	bumped := inbound
	bumped.BytesSent, bumped.LastSeen = 400, t0.Add(time.Second).Format(time.RFC3339)
	m, _ = Update(m, client.SummaryLine{Entries: []api.Entry{bumped}}, t0.Add(2*time.Second))
	m, _ = Update(m, Tick{}, t0.Add(2*time.Second))
	if m.store.Len() != 2 {
		t.Fatalf("store holds %d rows, want 2", m.store.Len())
	}
	if got, ok := m.store.Get(table.KeyOf(earlier)); !ok || got.BytesSent != 100 || got.Origin != api.OriginEarlier {
		t.Fatalf("earlier row = %+v ok=%v", got, ok)
	}
	if got, ok := m.store.Get(table.KeyOf(inbound)); !ok || got.BytesSent != 400 {
		t.Fatalf("inbound row = %+v ok=%v", got, ok)
	}
	m = selectRow(t, m, "sshd", true, t0.Add(3*time.Second))
	m = selectRow(t, m, "IP Addresses", true, t0.Add(4*time.Second))
	if got, want := rowTitles(m.rows), []string{"sshd", "IP Addresses", "[earlier]", "[inbound]"}; !slices.Equal(got, want) { // the earlier row is new: ahead of the frozen rank until the next re-sort
		t.Fatalf("rows = %v, want %v", got, want)
	}
}

// originAppEntries is a program known only by rows the daemon made without an event.
func originAppEntries(t0 time.Time) []api.Entry {
	return []api.Entry{
		{Program: "app", Path: "/usr/bin/app", Origin: api.OriginInbound, BytesSent: 323, LastSeen: t0.Format(time.RFC3339)},
		{Program: "app", Path: "/usr/bin/app", Origin: api.OriginEarlier, BytesSent: 100, LastSeen: t0.Format(time.RFC3339)},
	}
}

func TestOriginXOnAMarkedRowRefusesAndWritesNothing(t *testing.T) {
	t0 := feedTime()
	m := blockModelWith(t, t0, Options{Loc: time.UTC}, originAppEntries(t0), nil)
	m = selectRow(t, m, "app", true, t0.Add(2*time.Second))
	m = selectRow(t, m, "IP Addresses", true, t0.Add(3*time.Second))
	for i, title := range []string{"IP Addresses", "[inbound]", "[earlier]"} {
		at := t0.Add(time.Duration(4+i) * time.Second)
		if i > 0 {
			m = selectRow(t, m, title, false, at)
		}
		m, fx := pressKey(m, "x", at.Add(time.Second))
		if m.notice != clean.Const("no rule can name it") || len(fx) != 0 || m.armed != "" {
			t.Fatalf("x on %q: notice=%q fx=%#v armed=%q, want the refusal and nothing sent", title, m.notice, fx, m.armed)
		}
	}
}

func TestOriginXOnTheProgramOfMarkedRowsBlocksIt(t *testing.T) {
	t0 := feedTime()
	m := blockModelWith(t, t0, Options{Loc: time.UTC}, originAppEntries(t0), nil)
	m, fx := pressKey(m, "x", t0.Add(time.Second))
	sends := sendsOf(fx)
	if len(sends) != 2 || sends[0].Req.Program != "app" || sends[0].Req.Path != "" || sends[0].Req.To != "0.0.0.0/0" || sends[1].Req.To != "::/0" {
		t.Fatalf("x on the program sent %#v, want its two deny rules", sends)
	}
	if len(m.batches) != 1 {
		t.Fatalf("batches = %d, want the one open block", len(m.batches))
	}
	for _, b := range m.batches {
		if b.note != clean.Const("the local network stays reachable") || b.total != 2 {
			t.Fatalf("block batch = %+v, want two requests and the local-network note", b)
		}
	}
}
