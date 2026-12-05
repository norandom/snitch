package api

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/contract"
	"github.com/norandom/snitch/internal/contract/contracttest"
)

func unresolvedEntry(tb *Table) *entry { return tb.m[unresolvedKey] }

// Req 3.2: bytes join the entry the cookie was observed with; the summary shows them.
func TestBytesJoinByCookie(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.Observe(cookieEv(ev("curl", "1.1.1.1", 443, "allow-rule"), 42))
	tb.Changed(time.Time{})
	tb.AddBytes(42, 1500, c.now())
	tb.AddBytes(42, 500, c.now())
	got := tb.Changed(time.Time{})
	if len(got) != 1 || got[0].BytesSent != 2000 || got[0].Program != "curl" {
		t.Fatalf("bytes: %+v", got)
	}
	if unresolvedEntry(tb) != nil {
		t.Fatal("no unknown entry for a known cookie")
	}
}

// Design "Cookies": bytes before the event are parked and drained by Observe.
func TestBytesPendingDrainedByObserve(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.AddBytes(7, 300, c.now())
	tb.Prune(c.now()) // a sweep: still parked (sweeps never age parked bytes)
	if tb.Len() != 0 {
		t.Fatal("parked bytes make no entry")
	}
	tb.Observe(cookieEv(ev("curl", "1.1.1.1", 443, "allow-rule"), 7))
	got := tb.Changed(time.Time{})
	if len(got) != 1 || got[0].BytesSent != 300 {
		t.Fatalf("drained: %+v", got)
	}
	tb.Prune(c.now())
	if unresolvedEntry(tb) != nil {
		t.Fatal("drained bytes must not reach the unknown entry")
	}
}

// Req 3.4, 5.3: bytes nobody claims go to the unresolved row (the wire's "unknown" entry,
// marked) after the second owner lookup that does not find them; not the floor.
func TestBytesUnknownAfterTwoLookups(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.AddBytes(9, 100, c.now())
	tb.LookupPass(c.now()) // first lookup that finds nothing: still parked
	c.advance(2 * time.Second)
	tb.AddBytes(9, 23, c.now()) // more bytes on the parked cookie
	tb.LookupPass(c.now())      // second lookup that finds nothing: books to unresolved
	u := unresolvedEntry(tb)
	if u == nil || u.bytes != 123 {
		t.Fatalf("unresolved entry: %+v", u)
	}
	got := snapshot(t, tb, 15*time.Minute)
	if len(got) != 1 || got[0].Program != UnknownProgram || got[0].BytesSent != 123 || got[0].Addr != "" ||
		got[0].Origin != OriginUnresolved {
		t.Fatalf("unresolved in snapshot: %+v", got)
	}
	if _, parked := tb.pending[9]; parked {
		t.Fatal("booked bytes must leave pending")
	}
	tb.AddBytes(9, 1, c.now()) // the cookie is still unknown: parks again
	if u.bytes != 123 {
		t.Fatal("a new parking round starts for the same cookie")
	}
}

// The daemon binds what a run found and passes afterwards: a cookie the second lookup finds is
// bound, not booked, and the pass that follows does not count it.
func TestPendingFoundOnSecondLookupIsBoundNotBooked(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.AddBytes(6, 40, c.now())
	tb.LookupPass(c.now()) // first run: nothing found
	c.advance(10 * time.Second)
	if !tb.BindOwner(6, "sshd", "/usr/sbin/sshd", "", OriginInbound, c.now()) {
		t.Fatal("a cookie the second run finds is bound")
	}
	if n := tb.LookupPass(c.now()); n != 0 {
		t.Fatalf("a cookie the run found is not counted by its pass: %d booked", n)
	}
	checkBound(t, tb, 6, sshdInbound, 40)
}

// The preamble's wire rule holds for a bound row too: an owner outside the rules file is
// program "unknown" with its path, never an empty program and never without the path.
func TestOwnerBindOutsideProgramStaysUnknownWithItsPath(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.AddBytes(11, 70, c.now())
	if !tb.BindOwner(11, UnknownProgram, "/opt/bin/tool", "", OriginEarlier, c.now()) {
		t.Fatal("an owner outside the rules file binds as unknown, with its path")
	}
	row := onlyRow(t, tb.Changed(time.Time{}))
	want := Entry{Program: UnknownProgram, Path: "/opt/bin/tool", FirstSeen: stamp(t0), LastSeen: stamp(t0),
		BytesSent: 70, Rate: 7, Origin: OriginEarlier}
	if !reflect.DeepEqual(row, want) { // a row carries a trace (a slice): not comparable with ==
		t.Fatalf("the bound row\n got %+v\nwant %+v", row, want)
	}
	b := string(Encode(row))
	if !strings.HasPrefix(b, `{"program":"unknown","path":"/opt/bin/tool","addr":"",`) ||
		!strings.HasSuffix(b, `"verdict":"","origin":"earlier"}`+"\n") {
		t.Fatalf("on the wire: %s", b)
	}
}

// Bytes keep the time they arrived when an owner binds them, the twin of the booked case:
// parked at t0 and bound 65 minutes later, they are out of the minute windows and in the 24h
// row with the origin (bind books them where they arrived, not at the binding).
func TestPendingBytesKeepTheirTimeWhenBound(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.AddBytes(8, 100, c.now())
	c.advance(65 * time.Minute)
	if !tb.BindOwner(8, "sshd", "/usr/sbin/sshd", "", OriginInbound, c.now()) {
		t.Fatal("a parked cookie binds to its owner")
	}
	for _, w := range []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour} {
		if got := snapshot(t, tb, w); len(got) != 0 {
			t.Fatalf("the %v window shows bytes of 65 minutes ago: %+v", w, got)
		}
	}
	row := onlyRow(t, snapshot(t, tb, 24*time.Hour))
	if row.BytesSent != 100 || row.Origin != OriginInbound {
		t.Fatalf("24h window: %+v", row)
	}
}

// Design "Contracts": every cookie maps to a present entry (TestCookiesFollowEntries).
func TestBytesCookiesFollowEntries(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.Max = 1
	tb.Observe(cookieEv(ev("a", "1.1.1.1", 1, "allow-rule"), 1))
	tb.Observe(cookieEv(ev("b", "1.1.1.1", 2, "allow-rule"), 2)) // evicts a and cookie 1
	if _, ok := tb.cookies[1]; ok || len(tb.cookies) != 1 {
		t.Fatalf("cookies after eviction: %v", tb.cookies)
	}
	tb.AddBytes(1, 10, c.now()) // parks: the entry is gone
	if tb.m[keyOf(ev("b", "1.1.1.1", 2, "allow-rule"))].bytes != 0 {
		t.Fatal("bytes of an evicted cookie landed on another entry")
	}
	tb.cookies[77] = binding{key: Key{Program: "ghost"}}
	contracttest.Panics(t, contract.InvariantKind, func() { tb.AddBytes(77, 1, c.now()) })
}

// A socket reused for another destination (UDP) follows the latest key.
func TestBytesCookieRemap(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	a := cookieEv(ev("dns", "1.1.1.1", 53, "allow-rule"), 3)
	b := cookieEv(ev("dns", "9.9.9.9", 53, "allow-rule"), 3)
	tb.Observe(a)
	tb.Observe(b)
	tb.AddBytes(3, 64, c.now())
	if tb.m[keyOf(a)].bytes != 0 || tb.m[keyOf(b)].bytes != 64 {
		t.Fatal("bytes must follow the latest destination")
	}
	if len(tb.m[keyOf(a)].cookies) != 0 || len(tb.m[keyOf(b)].cookies) != 1 {
		t.Fatalf("cookie lists: %v %v", tb.m[keyOf(a)].cookies, tb.m[keyOf(b)].cookies)
	}
	tb.Max = 2
	tb.Observe(ev("other", "1.1.1.1", 1, "allow-rule")) // full: evicts a (older), b stays with cookie 3
	if k, ok := tb.cookies[3]; !ok || k.key != keyOf(b) {
		t.Fatalf("cookie 3 after evicting a: %v %v", k, ok)
	}
}

// Req 3.6: a live entry's cookie index is bounded: cookies idle for CookieIdle leave both maps
// on the sweep; the entry and its bytes stay.
func TestBytesCookiesExpire(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	e := ev("curl", "1.1.1.1", 443, "allow-rule")
	const n = 1000
	for i := uint64(1); i <= n; i++ {
		tb.Observe(cookieEv(e, i))
		tb.AddBytes(i, 1, c.now())
	}
	en := tb.m[keyOf(e)]
	if len(tb.cookies) != n || len(en.cookies) != n {
		t.Fatalf("cookies before: %d %d", len(tb.cookies), len(en.cookies))
	}
	c.advance(CookieIdle - time.Second)
	tb.AddBytes(n, 1, c.now()) // the last cookie is still sending
	c.advance(time.Second)
	tb.Prune(c.now())
	if len(tb.cookies) != 1 || len(en.cookies) != 1 || en.cookies[0] != n {
		t.Fatalf("cookies after prune: %d in the index, %d on the entry", len(tb.cookies), len(en.cookies))
	}
	if tb.Len() != 1 || en.bytes != n+1 {
		t.Fatalf("entry after prune: len %d bytes %d", tb.Len(), en.bytes)
	}
	tb.AddBytes(1, 5, c.now()) // an expired cookie parks like an unknown one
	if en.bytes != n+1 {
		t.Fatal("expired cookie must not reach the entry")
	}
	checkCookies(t, tb)
}

// Parked counts the cookies with bytes parked, for the daemon's owner lookup (desktop-split
// 2.3): zero on an empty table and after a bind, a lookup that books, or an event's claim; a
// sweep leaves it as it was; bytes of zero park nothing.
func TestParkedCountsTheCookiesWithParkedBytes(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.AddBytes(9, 0, c.now())
	if n := tb.Parked(); n != 0 {
		t.Fatalf("zero bytes park nothing: %d", n)
	}
	tb.AddBytes(9, 100, c.now())
	tb.AddBytes(7, 40, c.now())
	if n := tb.Parked(); n != 2 {
		t.Fatalf("two cookies parked, Parked says %d", n)
	}
	tb.Prune(c.now())
	if n := tb.Parked(); n != 2 {
		t.Fatalf("a sweep does not age parked bytes: %d", n)
	}
	tb.Observe(cookieEv(ev("curl", "1.1.1.1", 443, "allow-rule"), 7))
	tb.BindOwner(9, "sshd", "/usr/sbin/sshd", "", OriginInbound, c.now())
	if n := tb.Parked(); n != 0 {
		t.Fatalf("a claimed and a bound cookie leave nothing parked: %d", n)
	}
	tb.AddBytes(5, 10, c.now())
	tb.LookupPass(c.now())
	tb.LookupPass(c.now())
	if n := tb.Parked(); n != 0 {
		t.Fatalf("a booked cookie is no longer parked: %d", n)
	}
}
