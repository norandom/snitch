package api

import (
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/contract"
	"github.com/norandom/snitch/internal/contract/contracttest"
)

var (
	sshdInbound = Key{Program: "sshd", Path: "/usr/sbin/sshd", Origin: OriginInbound}
	sshdEarlier = Key{Program: "sshd", Path: "/usr/sbin/sshd", Origin: OriginEarlier}
)

// onlyRow returns the single row of rows.
func onlyRow(t *testing.T, rows []Entry) Entry {
	t.Helper()
	if len(rows) != 1 {
		t.Fatalf("rows %+v, want exactly one", rows)
	}
	return rows[0]
}

// checkBound asserts that key's row holds exactly bytes, that cookie is bound to it and no
// longer parked, and that nothing reached the unresolved row; it returns the row.
func checkBound(t *testing.T, tb *Table, cookie uint64, key Key, bytes uint64) *entry {
	t.Helper()
	en := tb.m[key]
	if en == nil || en.bytes != bytes {
		t.Fatalf("row %v: %+v, want %d bytes", key, en, bytes)
	}
	if b, ok := tb.cookies[cookie]; !ok || b.key != key {
		t.Fatalf("cookie %d must follow %v: %+v %v", cookie, key, b, ok)
	}
	if _, parked := tb.pending[cookie]; parked {
		t.Fatalf("cookie %d is still parked", cookie)
	}
	if unresolvedEntry(tb) != nil {
		t.Fatal("a bound cookie never reaches the unresolved row")
	}
	return en
}

// checkUnresolved asserts that the unresolved row holds exactly bytes.
func checkUnresolved(t *testing.T, tb *Table, bytes uint64) {
	t.Helper()
	if u := unresolvedEntry(tb); u == nil || u.bytes != bytes {
		t.Fatalf("the unresolved row: %+v, want %d bytes", u, bytes)
	}
}

// Req 5.3, desktop-split 2.2: bytes parked for a cookie are bound to the owner after the fact,
// all of them, and the bytes that follow go to the owner's row too.
func TestOwnerBindLateKeepsAllBytes(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.AddBytes(7, 300, c.now())
	tb.Prune(c.now())
	c.advance(2 * time.Second)
	tb.AddBytes(7, 23, c.now()) // more bytes while still parked
	if !tb.BindOwner(7, "sshd", "/usr/sbin/sshd", "", OriginInbound, c.now()) {
		t.Fatal("a parked cookie binds to its owner")
	}
	checkBound(t, tb, 7, sshdInbound, 323)
	want := Entry{Program: "sshd", Path: "/usr/sbin/sshd", FirstSeen: stamp(c.now()), LastSeen: stamp(c.now()),
		BytesSent: 323, Rate: 32.3, Origin: OriginInbound}
	if row := onlyRow(t, tb.Changed(time.Time{})); !reflect.DeepEqual(row, want) {
		t.Fatalf("the bound row\n got %+v\nwant %+v", row, want)
	}
	c.advance(time.Second)
	tb.AddBytes(7, 10, c.now())
	checkBound(t, tb, 7, sshdInbound, 333)
	checkCookies(t, tb)
}

// A cookie that is not parked binds nothing: never seen, claimed by an event, bound already,
// or booked as unresolved. The table is left as it was.
func TestOwnerBindIgnoredWhenNotParked(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	bind := func(cookie uint64) bool {
		return tb.BindOwner(cookie, "sshd", "/usr/sbin/sshd", "", OriginEarlier, c.now())
	}
	if bind(1) {
		t.Fatal("a cookie never seen binds nothing")
	}
	tb.Observe(cookieEv(ev("curl", "1.1.1.1", 443, "allow-rule"), 2))
	if bind(2) {
		t.Fatal("a cookie an event claimed binds nothing")
	}
	if tb.Len() != 1 {
		t.Fatalf("nothing parked, nothing bound: %d entries", tb.Len())
	}
	tb.AddBytes(3, 50, c.now())
	if !bind(3) || bind(3) {
		t.Fatal("a parked cookie binds once; the second call binds nothing")
	}
	checkStaysBooked(t, tb, checkBound(t, tb, 3, sshdEarlier, 50))
}

// checkStaysBooked parks bytes for a fresh cookie, lets two lookups miss it and checks that a
// late owner binds nothing: the bytes stay in the unresolved row and the row bound earlier
// does not grow.
func checkStaysBooked(t *testing.T, tb *Table, earlier *entry) {
	t.Helper()
	const cookie, fresh = 4, 60
	tb.AddBytes(cookie, fresh, tb.now())
	tb.LookupPass(tb.now())
	tb.LookupPass(tb.now())
	if tb.BindOwner(cookie, "sshd", "/usr/sbin/sshd", "", OriginEarlier, tb.now()) {
		t.Fatal("a cookie booked as unresolved binds nothing")
	}
	checkUnresolved(t, tb, fresh)
	if earlier.bytes != 50 || len(tb.pending) != 0 {
		t.Fatalf("a refused binding moves no bytes: %d kept, pending %v", earlier.bytes, tb.pending)
	}
}

// Design "Contracts": an owner is bound as inbound or earlier and is named; a refused call
// leaves the cookie parked. Named means a program that is never empty and, when it is
// "unknown" (an owner outside the rules file), a path: the wire never shows a bound row
// with no program, nor "unknown" without its path.
func TestOwnerBindRequiresNamedOwnerAndOrigin(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.AddBytes(5, 1, c.now())
	for _, call := range []func(){
		func() { tb.BindOwner(5, "sshd", "/usr/sbin/sshd", "", OriginUnresolved, c.now()) },
		func() { tb.BindOwner(5, "sshd", "/usr/sbin/sshd", "", "later", c.now()) },
		func() { tb.BindOwner(5, "", "", "", OriginInbound, c.now()) },
		func() { tb.BindOwner(5, "", "/usr/sbin/sshd", "", OriginInbound, c.now()) },
		func() { tb.BindOwner(5, "", "/usr/sbin/sshd", "", OriginEarlier, c.now()) },
		func() { tb.BindOwner(5, UnknownProgram, "", "", OriginInbound, c.now()) },
		func() { tb.BindOwner(5, UnknownProgram, "", "", OriginEarlier, c.now()) },
	} {
		contracttest.Panics(t, contract.Precondition, call)
	}
	if _, parked := tb.pending[5]; !parked || tb.Len() != 0 {
		t.Fatal("a refused binding leaves the cookie parked and makes no row")
	}
}

// Req 5.3: parked bytes age by owner lookups, not by sweeps. A cookie survives the sweeps and
// the first lookup that does not find it.
func TestPendingSurvivesSweepsAndOneLookup(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.AddBytes(9, 100, c.now())
	for range 5 { // more sweeps than the two that used to book it
		c.advance(2 * time.Second)
		tb.Prune(c.now())
	}
	if n := tb.LookupPass(c.now()); n != 0 || tb.Len() != 0 {
		t.Fatalf("after five sweeps the first lookup booked %d cookies, want 0 and no row", n)
	}
	if _, parked := tb.pending[9]; !parked {
		t.Fatal("a parked cookie survives the sweeps and the first lookup that does not find it")
	}
}

// Req 5.3: the second lookup that does not find a cookie books it to the unresolved row, and
// only a lookup does: sweeps in between leave it parked.
func TestPendingBookedBySecondLookup(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.AddBytes(9, 100, c.now())
	tb.LookupPass(c.now())
	for range 3 {
		c.advance(2 * time.Second)
		tb.Prune(c.now())
	}
	if _, parked := tb.pending[9]; !parked {
		t.Fatal("sweeps after the first lookup do not age the cookie")
	}
	if n := tb.LookupPass(c.now()); n != 1 {
		t.Fatalf("the second lookup books %d cookies, want 1", n)
	}
	if _, parked := tb.pending[9]; parked {
		t.Fatal("a booked cookie leaves the parked set")
	}
	checkUnresolved(t, tb, 100)
	if n := tb.LookupPass(c.now()); n != 0 {
		t.Fatalf("nothing is left to book, got %d", n)
	}
}

// Each cookie counts the lookups since it parked: one that parks after a lookup misses that
// one, and a pass returns how many cookies it booked.
func TestOwnerLookupCountsPerCookie(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.AddBytes(1, 10, c.now())
	c.advance(10 * time.Second)
	tb.AddBytes(2, 20, c.now())
	pass := func(want int) {
		t.Helper()
		c.advance(10 * time.Second)
		if n := tb.LookupPass(c.now()); n != want {
			t.Fatalf("at %s the pass booked %d cookies, want %d", c.now().Format("15:04"), n, want)
		}
	}
	pass(0)                     // 1 and 2: one miss each
	tb.AddBytes(3, 30, c.now()) // parks after the first pass
	pass(2)                     // 1 and 2 have their second miss and are booked; 3 its first
	if len(tb.pending) != 1 {
		t.Fatalf("pending after the second pass: %v", tb.pending)
	}
	pass(1) // 3: its second miss books it
	if len(tb.pending) != 0 {
		t.Fatalf("pending after the third pass: %v", tb.pending)
	}
	checkUnresolved(t, tb, 60)
}

// Bytes keep the time they arrived when a lookup books them: a window that no longer holds
// that minute does not show them (the buckets date the bytes, not the lookup), and the one
// that does shows them with the unresolved origin.
func TestPendingBytesKeepTheirTimeWhenBooked(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.AddBytes(8, 100, c.now())
	c.advance(time.Hour)
	if n := tb.LookupPass(c.now()) + tb.LookupPass(c.now()); n != 1 {
		t.Fatalf("booked %d cookies, want 1", n)
	}
	if got := snapshot(t, tb, 15*time.Minute); len(got) != 0 {
		t.Fatalf("an hour-old bytes in the 15m window: %+v", got)
	}
	row := onlyRow(t, snapshot(t, tb, 24*time.Hour))
	if row.BytesSent != 100 || row.Origin != OriginUnresolved {
		t.Fatalf("24h window: %+v", row)
	}
}

// A socket its owner bound that later makes a decision follows that event's row, as any reused
// socket does; the owner's row keeps the bytes booked before.
func TestOwnerBoundCookieFollowsLaterEvent(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.AddBytes(7, 100, c.now())
	tb.BindOwner(7, "curl", "/usr/bin/curl", "", OriginEarlier, c.now())
	e := cookieEv(ev("curl", "1.1.1.1", 443, "allow-rule"), 7)
	tb.Observe(e)
	c.advance(time.Second)
	tb.AddBytes(7, 5, c.now())
	if en := tb.m[Key{Program: "curl", Path: "/usr/bin/curl", Origin: OriginEarlier}]; en == nil || en.bytes != 100 {
		t.Fatalf("the owner's row: %+v", en)
	}
	if en := tb.m[keyOf(e)]; en == nil || en.bytes != 5 || en.comm != "" {
		t.Fatalf("the event's row: %+v", en)
	}
	checkCookies(t, tb)
}

// Design "Contracts": the owner operations take the table lock like every other writer, so
// the pump, the sweep and the owner job may run together (run under -race). Afterwards a
// cookie is parked or bound, never both, and every bound cookie maps to a present entry.
func TestOwnerOperationsRunTogether(t *testing.T) {
	tb := newTable(newClock())
	var wg sync.WaitGroup
	for g := uint64(0); g < 4; g++ {
		wg.Add(1)
		go func(g uint64) {
			defer wg.Done()
			for i := uint64(0); i < 200; i++ {
				cookie := g*1000 + i + 1
				tb.AddBytes(cookie, 1, t0)
				tb.BindOwner(cookie, "p", "/bin/p", "", OriginInbound, t0)
				tb.AddBytes(cookie, 1, t0)
				tb.LookupPass(t0)
				tb.Prune(t0)
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 200 {
			tb.Changed(t0)
			tb.Snapshot(time.Hour)
		}
	}()
	wg.Wait()
	checkCookies(t, tb)
	for cookie := range tb.cookies {
		if _, parked := tb.pending[cookie]; parked {
			t.Fatalf("cookie %d is parked and bound", cookie)
		}
	}
}
