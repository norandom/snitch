package api

import (
	"maps"
	"strings"
	"testing"
	"time"
)

// Req 5.3: the three origins, one constant each, and the wire keeps "unknown" as the program
// of the unresolved row. Only inbound and earlier bind an owner.
func TestOriginConstants(t *testing.T) {
	if OriginInbound != "inbound" || OriginEarlier != "earlier" || OriginUnresolved != "unresolved" ||
		UnknownProgram != "unknown" {
		t.Fatalf("origins drifted: %q %q %q %q", OriginInbound, OriginEarlier, OriginUnresolved, UnknownProgram)
	}
	for origin, binds := range map[string]bool{OriginInbound: true, OriginEarlier: true, OriginUnresolved: false, "": false} {
		if isOwnerOrigin(origin) != binds {
			t.Errorf("isOwnerOrigin(%q) is %v", origin, isOwnerOrigin(origin))
		}
	}
}

// The two facts are optional keys, written after every older key and only when set.
func TestOriginAndCommAreOptionalKeys(t *testing.T) {
	e := Entry{Name: "n", Origin: OriginInbound, Comm: "curl"}
	wantKeys(t, keysOf(t, e), "program", "path", "addr", "name", "port", "protocol", "allowCount", "denyCount",
		"firstSeen", "lastSeen", "lastAllowed", "lastBlocked", "bytesSent", "rate", "verdict", "origin", "comm")
	if b := string(Encode(e)); !strings.HasSuffix(b, `"verdict":"","origin":"inbound","comm":"curl"}`+"\n") {
		t.Fatalf("the facts come last: %s", b)
	}
	for _, k := range keysOf(t, Entry{}) {
		if k == "origin" || k == "comm" {
			t.Fatalf("an entry without the facts includes %s", k)
		}
	}
}

// Req 5.3: an entry carries the process name of its last event that has one, and nothing when
// no event named one; the summary and every window's snapshot carry it.
func TestOriginEntryCarriesCommOfLastEvent(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	e := ev("curl", "1.1.1.1", 443, "allow-rule")
	e.Comm = "curl"
	tb.Observe(e)
	if row := onlyRow(t, tb.Changed(time.Time{})); row.Comm != "curl" || row.Origin != "" {
		t.Fatalf("first event: %+v", row)
	}
	c.advance(time.Second)
	e.Comm = "curl-8" // the same executable under another thread name
	tb.Observe(e)
	e.Comm = "" // an event that names no process does not erase the last name given
	tb.Observe(e)
	tb.Observe(ev("silent", "1.1.1.1", 443, "allow-rule")) // none of its events names a process
	// the summary, then a snapshot of every window: the comm travels with the row
	want := map[string]string{"curl": "curl-8", "silent": ""}
	if got := commsOf(tb.Changed(time.Time{})); !maps.Equal(got, want) {
		t.Fatalf("summary comms %v", got)
	}
	for _, w := range Windows {
		if got := commsOf(snapshot(t, tb, w)); !maps.Equal(got, want) {
			t.Fatalf("window %v comms %v", w, got)
		}
	}
}

// commsOf is each row's comm by program.
func commsOf(rows []Entry) map[string]string {
	comms := map[string]string{}
	for _, row := range rows {
		comms[row.Program] = row.Comm
	}
	return comms
}

// goldenTable is two event-made rows with bytes on their cookies: no parked byte, so no row
// needs the origin or the comm facts.
func goldenTable() *Table {
	c := newClock()
	tb := newTable(c)
	tb.Observe(cookieEv(ev("curl", "1.1.1.1", 443, "allow-rule"), 42))
	tb.Observe(cookieEv(ev("unknown", "2620:fe::fe", 53, "deny-rule"), 43))
	c.advance(time.Second)
	tb.AddBytes(42, 1500, c.now())
	tb.AddBytes(43, 64, c.now())
	return tb
}

// The rows of goldenTable as the table encoded them before the origin and comm facts existed
// (desktop-split task 2.2, at f80a1f5), most recently active first.
var goldenRows = []string{
	`{"program":"unknown","path":"/usr/bin/unknown","addr":"2620:fe::fe","port":53,"protocol":"tcp","allowCount":0,` +
		`"denyCount":1,"firstSeen":"2026-10-11T12:00:00Z","lastSeen":"2026-10-11T12:00:01Z","lastAllowed":"",` +
		`"lastBlocked":"2026-10-11T12:00:00Z","bytesSent":64,"rate":6.4,"verdict":"deny-rule"}`,
	`{"program":"curl","path":"/usr/bin/curl","addr":"1.1.1.1","port":443,"protocol":"tcp","allowCount":1,` +
		`"denyCount":0,"firstSeen":"2026-10-11T12:00:00Z","lastSeen":"2026-10-11T12:00:01Z",` +
		`"lastAllowed":"2026-10-11T12:00:00Z","lastBlocked":"","bytesSent":1500,"rate":150,"verdict":"allow-rule"}`,
}

// encoded renders rows as the daemon writes them, one line each.
func encoded(t *testing.T, rows []Entry) string {
	t.Helper()
	var b strings.Builder
	for _, row := range rows {
		b.Write(Encode(row))
	}
	return b.String()
}

// goldenLines is goldenRows as the daemon writes them.
func goldenLines() string {
	return strings.Join(goldenRows, "\n") + "\n"
}

// Task 2.2's last clause: a snapshot without the new facts is byte-identical to the golden,
// in every window.
func TestSnapshotWithoutFactsIsGolden(t *testing.T) {
	tb := goldenTable()
	for _, w := range Windows {
		if got := encoded(t, snapshot(t, tb, w)); got != goldenLines() {
			t.Fatalf("window %v\n got %s\nwant %s", w, got, goldenLines())
		}
	}
}

// ... and so is the summary line built from the changed rows.
func TestSummaryWithoutFactsIsGolden(t *testing.T) {
	rows := goldenTable().Changed(time.Time{})
	s := Summary{Type: "summary", Since: stamp(t0), Entries: rows}
	want := `{"type":"summary","id":0,"since":"2026-10-11T12:00:00Z","entries":[` +
		strings.Join(goldenRows, ",") + "]}\n"
	if got := string(Encode(s)); got != want {
		t.Fatalf("summary\n got %s\nwant %s", got, want)
	}
}

// The unresolved row is the wire's "unknown" entry as before, now marked: the program value is
// not renamed, there is no path and no address, and the origin says what clients label it.
func TestOriginUnresolvedRowIsTheMarkedUnknownEntry(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.AddBytes(9, 100, c.now())
	tb.LookupPass(c.now())
	tb.LookupPass(c.now())
	row := onlyRow(t, tb.Changed(time.Time{}))
	if row.Program != UnknownProgram || row.Path != "" || row.Addr != "" || row.Port != 0 ||
		row.Protocol != "" || row.Origin != OriginUnresolved || row.Comm != "" {
		t.Fatalf("unresolved row: %+v", row)
	}
	if b := string(Encode(row)); !strings.HasSuffix(b, `"verdict":"","origin":"unresolved"}`+"\n") {
		t.Fatalf("unresolved row on the wire: %s", b)
	}
}

// bytesByOrigin totals the rows' bytes by origin. Every row is the program's; a row with an
// address was made by an event and carries no origin.
func bytesByOrigin(t *testing.T, rows []Entry) map[string]uint64 {
	t.Helper()
	byOrigin := map[string]uint64{}
	for _, row := range rows {
		if row.Program != "curl" || row.Path != "/usr/bin/curl" {
			t.Fatalf("row: %+v", row)
		}
		if row.Addr != "" && row.Origin != "" {
			t.Fatalf("an event-made row carries no origin: %+v", row)
		}
		byOrigin[row.Origin] += row.BytesSent
	}
	return byOrigin
}

// A program's bytes split only as far as the origin requires: one row per origin for bytes
// booked without an event, and the program's event-made rows beside them, without an origin.
func TestOriginRowsSplitOnlyByOrigin(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	for cookie, origin := range map[uint64]string{1: OriginInbound, 2: OriginInbound, 3: OriginEarlier} {
		tb.AddBytes(cookie, uint64(cookie)*50, c.now())
		if !tb.BindOwner(cookie, "curl", "/usr/bin/curl", "", origin, c.now()) {
			t.Fatalf("cookie %d did not bind", cookie)
		}
	}
	tb.Observe(cookieEv(ev("curl", "10.0.0.5", 22, "deny-rule"), 4))
	if tb.Len() != 3 {
		t.Fatalf("want three rows, got %d", tb.Len())
	}
	want := map[string]uint64{OriginInbound: 150, OriginEarlier: 150, "": 0}
	if got := bytesByOrigin(t, tb.Changed(time.Time{})); !maps.Equal(got, want) {
		t.Fatalf("bytes per origin: %v", got)
	}
}

// The origin is part of what a row is, so a snapshot of any window shows it as long as the
// window holds the row's bytes.
func TestOriginSurvivesTheWindows(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.AddBytes(5, 100, c.now())
	tb.BindOwner(5, "sshd", "/usr/sbin/sshd", "", OriginInbound, c.now())
	c.advance(65 * time.Minute)
	tb.AddBytes(5, 50, c.now()) // the cookie is bound: the bytes reach the owner's row directly
	for w, want := range map[time.Duration]uint64{15 * time.Minute: 50, 30 * time.Minute: 50,
		time.Hour: 50, 24 * time.Hour: 150, 7 * 24 * time.Hour: 150} {
		row := onlyRow(t, snapshot(t, tb, w))
		if row.BytesSent != want || row.Origin != OriginInbound {
			t.Fatalf("window %v: %+v, want %d bytes", w, row, want)
		}
	}
}
