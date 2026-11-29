package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	snitchbpf "github.com/norandom/snitch/internal/bpf"
)

// desktop-split 2.3 (Req 5.3, 5.4): the daemon resolves the owners of parked cookies.

// A configured program binds by its name with its executable path, a program outside the rules
// file as "unknown" by its path (never an empty program), each with the path read once per
// process; a record whose cookie is not parked binds nothing.
func TestOwnerLookupBindsConfiguredAndUnknownOwners(t *testing.T) {
	r := newOwnersRig(t)
	r.table.AddBytes(7, 300, r.clock)
	r.table.AddBytes(8, 500, r.clock)
	r.yield(snitchbpf.OwnersOwner{Cookie: 7, ExeIno: 7, ExeDev: 1, Pid: 10},
		snitchbpf.OwnersOwner{Cookie: 8, ExeIno: 99, ExeDev: 2, Pid: 20},
		snitchbpf.OwnersOwner{Cookie: 80, ExeIno: 99, ExeDev: 2, Pid: 20}, // the same process, not parked
		snitchbpf.OwnersOwner{Cookie: 3, ExeIno: 1, ExeDev: 1, Pid: 30})
	r.exe = map[uint32]string{10: "/usr/bin/curl", 20: "/opt/tool/bin/tool", 30: "/bin/other"}
	r.tick(0)
	if got := r.bytesOf("curl", "/usr/bin/curl", api.OriginEarlier); got != 300 {
		t.Fatalf("the configured owner's row has %d bytes, want 300: %+v", got, r.rows)
	}
	if got := r.bytesOf(api.UnknownProgram, "/opt/tool/bin/tool", api.OriginEarlier); got != 500 {
		t.Fatalf("the other owner's row has %d bytes, want 500: %+v", got, r.rows)
	}
	if len(r.rows) != 2 || r.row("", "", "") != nil || r.row(api.UnknownProgram, "", api.OriginEarlier) != nil {
		t.Fatalf("two rows, each named: %+v", r.rows)
	}
	r.parked(0)
	r.counts(1, 2, 0)
}

// The join (Req 5.3): an established TCP socket whose local port something listens on is
// inbound, the reply side of a connection a peer opened; every other socket the iterator finds
// is earlier, a socket the dump did not list included.
func TestOwnerLookupTellsInboundFromEarlierByTheSocketTable(t *testing.T) {
	r := newOwnersRig(t)
	r.socks.listening[22] = true
	r.socks.listening[443] = true
	r.socks.add(sockRow{cookie: 1, localPort: 22, state: tcpEstablished})
	r.socks.add(sockRow{cookie: 2, localPort: 40001, state: tcpEstablished})
	r.socks.add(sockRow{cookie: 3, localPort: 22, state: tcpListen}) // the listener itself
	r.socks.add(sockRow{cookie: 4, localPort: 51000, state: 4})      // FIN_WAIT1: not established
	r.socks.add(sockRow{cookie: 5, localPort: 22, state: 8})         // CLOSE_WAIT: established once, no longer
	// cookie 6 is in the walk but not in the dump: closed between the two reads
	recs := []snitchbpf.OwnersOwner{{Cookie: 6, ExeIno: 9, ExeDev: 9, Pid: 16}}
	for c := uint64(1); c <= 5; c++ {
		recs = append(recs, snitchbpf.OwnersOwner{Cookie: c, ExeIno: 9, ExeDev: 9, Pid: uint32(c)})
		r.exe[uint32(c)] = "/bin/p"
	}
	r.exe[16] = "/bin/p"
	for _, rec := range recs {
		r.table.AddBytes(rec.Cookie, uint64(rec.Cookie)*100, r.clock)
	}
	r.yield(recs...)
	r.tick(0)
	if got := r.bytesOf("unknown", "/bin/p", api.OriginInbound); got != 100 {
		t.Fatalf("the inbound row holds %d bytes, want 100 (cookie 1): %+v", got, r.rows)
	}
	if got := r.bytesOf("unknown", "/bin/p", api.OriginEarlier); got != 200+300+400+500+600 {
		t.Fatalf("the earlier row holds %d bytes, want 2000: %+v", got, r.rows)
	}
	r.parked(0)
}

// A cookie two lookups did not find is booked to the unidentified row and counted in the
// daemon; the first lookup leaves it parked and counts nothing.
func TestOwnerLookupCountsAMissAfterTwoLookups(t *testing.T) {
	r := newOwnersRig(t)
	r.table.AddBytes(9, 100, r.clock)
	r.tick(0)
	r.parked(1)
	r.counts(1, 0, 0)
	r.tick(10 * time.Second)
	r.parked(0)
	r.counts(2, 0, 1)
	if e := r.row(api.UnknownProgram, "", api.OriginUnresolved); e == nil || e.BytesSent != 100 {
		t.Fatalf("the unresolved row must hold the 100 bytes: %+v", r.rows)
	}
	r.tick(10 * time.Second) // nothing is parked: the third lookup runs nothing
	r.counts(2, 0, 1)
}

// The rate limit (design "Performance"): one run per 10 s, whatever calls the tick, on a
// steady clock over many ticks: no tick is skipped. The job's own jitter is allowed for (a
// tick that comes a little short of the period because the previous one ran late is not a
// skipped lookup), and a second run inside the period is refused whole: no walk, no dump, no
// pass.
func TestOwnerLookupRunsAtMostEveryTenSeconds(t *testing.T) {
	r := newOwnersRig(t)
	r.table.AddBytes(9, 1, r.clock)
	if lookupEvery != 10*time.Second {
		t.Fatalf("the period is %v, the design says 10 s", lookupEvery)
	}
	r.tick(0)
	for i := 1; i <= 6; i++ { // a steady clock, a fresh cookie parked before every tick: each runs
		r.table.AddBytes(uint64(100+i), 1, r.clock)
		r.tick(lookupEvery)
		if r.walks != i+1 || r.dumps != i+1 || r.passes != i+1 {
			t.Fatalf("tick %d of a steady clock: walks %d dumps %d passes %d, want %d each", i, r.walks, r.dumps, r.passes, i+1)
		}
	}
	runs := r.walks
	r.table.AddBytes(200, 1, r.clock)       // parked throughout what follows
	r.tick(lookupEvery / 2)                 // half a period after the previous run
	r.tick(lookupEvery/2 - lookupSlack - 1) // and just before the slack would allow one
	if r.walks != runs || r.passes != runs {
		t.Fatalf("a second run inside the period: walks %d passes %d, want %d", r.walks, r.passes, runs)
	}
	r.tick(1) // the period less the slack is the earliest a tick may run
	if r.walks != runs+1 {
		t.Fatalf("a tick the slack allows was refused: walks %d, want %d", r.walks, runs+1)
	}
}

// The limit keeps the time the clock delegate gave, monotonic reading included (time.Time's
// String shows the reading), so the wall clock's steps never reach it: on the real clock a
// second run waits the period and may begin when it has passed.
func TestOwnerLookupKeepsTheClocksMonotonicReading(t *testing.T) {
	r := newOwnersRig(t)
	r.o.now = time.Now
	r.table.AddBytes(9, 1, r.clock)
	r.tick(0)
	last := r.o.last.Load()
	if last == nil || !strings.Contains(last.String(), " m=") {
		t.Fatalf("the last run is kept without its monotonic reading: %v", last)
	}
	if r.o.due(last.Add(lookupEvery-time.Second)) || !r.o.due(last.Add(lookupEvery)) {
		t.Fatal("on the real clock: a second run waits the period, then may begin")
	}
}

// The job owns the iterator: when its context ends the link is released, once; a release that
// fails is one line, and an unavailable iterator has nothing to release.
func TestOwnerLookupJobReleasesTheIteratorWhenItEnds(t *testing.T) {
	r := newOwnersRig(t)
	r.releaseErr = errors.New("link: already closed")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.o.job()(ctx) }()
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("the job ends with its context, got %v", err)
	}
	equal(t, "releases", r.releases, 1)
	logged(t, r.logs, "owners: close iterator: link: already closed")
	r.loadErr = errors.New("unavailable")
	r.build()
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if err := r.o.job()(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("without the iterator the job still ends with its context, got %v", err)
	}
	equal(t, "releases", r.releases, 1)
}

// Nothing parked, nothing done: no walk, no dump, no pass; and an idle tick is not a run, so
// a cookie parked afterwards is looked up at the next tick without waiting for a period.
func TestOwnerLookupIdlesWhileNothingIsParked(t *testing.T) {
	r := newOwnersRig(t)
	r.yield(snitchbpf.OwnersOwner{Cookie: 5, ExeIno: 7, ExeDev: 1, Pid: 1})
	r.exe[1] = "/usr/bin/curl"
	for _, at := range []time.Duration{0, 10 * time.Second, 20 * time.Second} {
		r.tick(at)
	}
	if r.walks != 0 || r.dumps != 0 || r.passes != 0 || len(r.logs) != 0 {
		t.Fatalf("an idle host walked: walks %d dumps %d passes %d logs %q", r.walks, r.dumps, r.passes, r.logs)
	}
	r.table.AddBytes(5, 50, r.clock)
	r.tick(10 * time.Second)
	if r.walks != 1 || r.bytesOf("curl", "/usr/bin/curl", api.OriginEarlier) != 50 {
		t.Fatalf("the next tick must run: walks %d rows %+v", r.walks, r.rows)
	}
	r.parked(0)
}

// A record read without a reference can be stale (task 2.1): a socket without a cookie, a zero
// identity (a kernel thread), a pid that is gone (no executable to read) and a configured
// program whose path cannot be read bind nothing and age to unresolved through the pass.
func TestOwnerLookupLeavesStaleRecordsParked(t *testing.T) {
	r := newOwnersRig(t)
	r.yield(snitchbpf.OwnersOwner{Cookie: 11, ExeIno: 3, ExeDev: 1, Pid: 5},
		snitchbpf.OwnersOwner{Cookie: 12, ExeIno: 0, ExeDev: 0, Pid: 6},
		snitchbpf.OwnersOwner{Cookie: 13, ExeIno: 3, ExeDev: 1, Pid: 0},
		snitchbpf.OwnersOwner{Cookie: 14, ExeIno: 3, ExeDev: 1, Pid: 7},
		snitchbpf.OwnersOwner{Cookie: 15, ExeIno: 7, ExeDev: 1, Pid: 8},
		snitchbpf.OwnersOwner{Cookie: 0, ExeIno: 7, ExeDev: 1, Pid: 9})
	r.exe = map[uint32]string{5: "", 6: "/usr/bin/curl", 9: "/usr/bin/curl"} // 7 and 8: gone
	for c := uint64(11); c <= 15; c++ {
		r.table.AddBytes(c, 10, r.clock)
	}
	r.tick(0)
	r.parked(5)
	if len(r.rows) != 0 || r.walks != 1 {
		t.Fatalf("a stale record binds nothing: rows %+v", r.rows)
	}
	r.tick(10 * time.Second)
	r.parked(0)
	r.counts(2, 0, 5)
	if e := r.row(api.UnknownProgram, "", api.OriginUnresolved); e == nil || e.BytesSent != 50 {
		t.Fatalf("the unresolved row must hold the 50 bytes: %+v", r.rows)
	}
}

// A walk that fails after the load is a lookup that found nothing: one line per streak, the
// pass still runs (a cookie survives the first and is booked by the second), and a partial
// record is not trusted. A good walk ends the streak.
func TestOwnerLookupWalkFailureFindsNothing(t *testing.T) {
	r := newOwnersRig(t)
	r.table.AddBytes(7, 100, r.clock)
	r.yield(snitchbpf.OwnersOwner{Cookie: 7, ExeIno: 7, ExeDev: 1, Pid: 10}, snitchbpf.OwnersOwner{Cookie: 70, ExeIno: 7, ExeDev: 1, Pid: 10})
	r.exe[10] = "/usr/bin/curl"
	r.stream = r.stream[:24+7] // the second record is cut: the stream is not trusted
	r.tick(0)
	r.parked(1)
	r.tick(10 * time.Second)
	r.parked(0)
	r.counts(2, 0, 1)
	if e := r.row(api.UnknownProgram, "", api.OriginUnresolved); e == nil || e.BytesSent != 100 {
		t.Fatalf("the unresolved row must hold the bytes a failed walk left: %+v", r.rows)
	}
	r.walkErr = errors.New("can't create iterator: EPERM") // the same streak of failed walks
	r.table.AddBytes(8, 5, r.clock)
	r.tick(10 * time.Second)
	if len(r.logs) != 1 || r.logs[0] != "owners: iterator: unexpected EOF" {
		t.Fatalf("one line per streak of failed walks: %q", r.logs)
	}
	r.walkErr, r.stream = nil, nil
	r.yield(snitchbpf.OwnersOwner{Cookie: 8, ExeIno: 7, ExeDev: 1, Pid: 10})
	r.tick(10 * time.Second)
	if r.bytesOf("curl", "/usr/bin/curl", api.OriginEarlier) != 5 || len(r.logs) != 1 {
		t.Fatalf("a good walk binds and ends the streak: rows %+v logs %q", r.rows, r.logs)
	}
	r.walkErr = errors.New("can't create iterator: EPERM")
	r.table.AddBytes(9, 1, r.clock)
	r.tick(10 * time.Second)
	if len(r.logs) != 2 || r.logs[1] != "owners: iterator: can't create iterator: EPERM" {
		t.Fatalf("a new streak logs once more: %q", r.logs)
	}
}

// A socket table that cannot be read skips the whole run: no binds, no pass, one line per
// streak; the cookies wait for the next tick and are never labelled on a guess.
func TestOwnerLookupSocketTableFailureSkipsTheRun(t *testing.T) {
	r := newOwnersRig(t)
	r.table.AddBytes(7, 100, r.clock)
	r.yield(snitchbpf.OwnersOwner{Cookie: 7, ExeIno: 7, ExeDev: 1, Pid: 10})
	r.exe[10] = "/usr/bin/curl"
	r.sockErr = errors.New("netlink: refused")
	r.tick(0)
	r.tick(10 * time.Second)
	if r.walks != 0 || r.passes != 0 || len(r.logs) != 1 || r.logs[0] != "owners: socket table: netlink: refused" {
		t.Fatalf("walks %d passes %d logs %q", r.walks, r.passes, r.logs)
	}
	r.parked(1)
	r.sockErr = nil
	r.tick(10 * time.Second)
	if r.walks != 1 || r.bytesOf("curl", "/usr/bin/curl", api.OriginEarlier) != 100 {
		t.Fatalf("the next tick must bind: walks %d rows %+v", r.walks, r.rows)
	}
	r.parked(0)
	r.sockErr = errors.New("timed out")
	r.table.AddBytes(9, 1, r.clock)
	r.tick(10 * time.Second)
	if len(r.logs) != 2 || r.logs[1] != "owners: socket table: timed out" {
		t.Fatalf("a read that succeeded ends the streak, the next failure logs once more: %q", r.logs)
	}
}
