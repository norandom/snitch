// owners.go: the daemon resolves socket owners (desktop-split 5.3, 5.4; design "Naming a
// socket nobody saw connect").
//
// What it does. Bytes that reach a socket the daemon never saw connect are parked in the API's
// table (counting.go's sweep). While any cookie is parked, at most every 10 s, one lookup runs:
// the host's socket table (socktable.go), one walk of the kernel's socket-owner iterator
// (owners_iterator.go), which yields every socket's cookie with its owner's pid and executable
// identity, then for each record whose cookie is parked a binding: the owner named as an event
// is named (a configured program by its name, any other by its executable path, as program
// "unknown"), told inbound from earlier by the socket table. One pass over the table follows,
// which books the cookies two lookups did not find to the unidentified row; the daemon counts
// those misses and serves the count as owner_miss.
//
// Fail-safe implications. Everything here is optional and outside the verdict path: the
// iterator is read-only and only reports which sockets exist; nothing here decides on a
// connection or a packet. A load failure, a socket table that cannot be read, a walk that
// fails or a record that cannot name its owner is one log line per streak at most: the cookie
// stays parked or becomes unidentified, and the daemon never exits, denies or changes a mode
// because of it. Without the iterator the pass still runs, so parked bytes never pile up.
package main

import (
	"bufio"
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/norandom/snitch/internal/api"
	snitchbpf "github.com/norandom/snitch/internal/bpf"
	"github.com/norandom/snitch/internal/contract"
	"github.com/norandom/snitch/internal/jobs"
	"github.com/norandom/snitch/internal/rules"
)

const (
	// lookupEvery is the design's rate: owner iteration at most every 10 s.
	lookupEvery = 10 * time.Second
	// lookupSlack is what the rate limit lets a tick arrive early. The job's ticker fires on
	// schedule while the previous tick ran a little late, so two ticks' handling can be
	// microseconds short of the period: without the slack a steady ticker drops a share of its
	// ticks to a refused run. One run per 9.9 s is still the design's rate.
	lookupSlack = 100 * time.Millisecond
)

// ownerDeps are the seams of the owner lookups as function values: the table (how many cookies
// are parked, the binding, the pass), the iterator's load, the host's socket table, the loaded
// programs, /proc and the clock. Tests stub every one of them.
type ownerDeps struct {
	parked  func() int
	bind    func(cookie uint64, program, path, exe, origin string, now time.Time) bool
	pass    func(now time.Time) int
	load    func() (ownersIterator, error)
	sockets func() (sockTable, error)
	snap    func() *snapshot
	exe     func(pid uint32) string
	paths   *pathCache // paths remembered by executable identity; nil = none
	now     func() time.Time
	log     func(string)
}

// ownerLookup is the daemon's owner lookups over the API's table. open is nil when the
// iterator is unavailable and reason says why: every run then finds nothing; release closes
// the iterator when the job ends. runs, bound and miss are the daemon's own counts since
// since; last is when the previous run began, the rate limit's anchor, as the clock delegate
// gave it. The streaks belong to the one goroutine that ticks.
type ownerLookup struct {
	ownerDeps
	since        time.Time
	open         ownersWalk
	release      func() error
	reason       string
	runs         atomic.Uint64
	bound        atomic.Uint64
	miss         atomic.Uint64
	last         atomic.Pointer[time.Time]
	socketStreak streak // failures to read the socket table
	walkStreak   streak // failures of the iterator's walk
}

// streak logs the first failure of a run of failures and ends when its step succeeds: the
// journal gets one line per streak, like the sweep.
type streak bool

func (s *streak) fail(log func(string), what string, err error) {
	if !*s {
		log("owners: " + what + ": " + err.Error())
		*s = true
	}
}

func (s *streak) ok() { *s = false }

// newOwnerLookup builds the lookups and loads the iterator once. A load failure is one log
// line and never fatal (the model of attachCounting): the lookups run without it and the
// status reports it unavailable with the reason.
func newOwnerLookup(deps ownerDeps, since time.Time) *ownerLookup {
	contract.Require(deps.parked != nil && deps.bind != nil && deps.pass != nil && deps.load != nil &&
		deps.sockets != nil && deps.snap != nil && deps.exe != nil && deps.now != nil && deps.log != nil,
		"newOwnerLookup: nil delegate")
	contract.Require(!since.IsZero(), "newOwnerLookup: the counts need the start they count from")
	o := &ownerLookup{ownerDeps: deps, since: since}
	it, err := deps.load()
	if err != nil {
		o.reason = err.Error()
		o.log("owners iterator unavailable: " + verifierLog(err)) // the whole log; the status keeps reason
		return o
	}
	o.open, o.release = it.open, it.release
	return o
}

// job is the owner lookup job: one tick every lookupEvery until the run ends, and a tick never
// ends it. The job owns the iterator: when its context ends it releases the link and the
// object, as daemon.close does for the LSM links (daemon.go, at its cap, gets no line).
func (o *ownerLookup) job() jobs.Job {
	tick := jobs.Every(lookupEvery, o.tick)
	return func(ctx context.Context) error {
		defer o.releaseIterator()
		return tick(ctx)
	}
}

// releaseIterator closes the iterator when the job ends; a failure is one line, never fatal:
// the run is over, and the process exit closes whatever is left.
func (o *ownerLookup) releaseIterator() {
	if o.release == nil {
		return
	}
	if err := o.release(); err != nil {
		o.log("owners: close iterator: " + err.Error())
	}
}

// tick is one tick: nothing while no cookie is parked (an idle host never walks the kernel)
// and nothing inside the previous run's period, whatever calls it.
func (o *ownerLookup) tick(context.Context) error {
	now := o.now()
	if o.parked() == 0 || !o.due(now) {
		return nil
	}
	o.lookup(now)
	return nil
}

// due reports whether a run may begin at now and remembers it when it may. The limit keeps the
// time the clock delegate gave, monotonic reading included (time.Now carries one): a step of
// the wall clock neither skips a tick nor stalls the lookups. The rate limit is a run's
// beginning, so a run that then fails waits like any other.
func (o *ownerLookup) due(now time.Time) bool {
	if last := o.last.Load(); last != nil && now.Sub(*last) < lookupEvery-lookupSlack {
		return false
	}
	o.last.Store(&now)
	return true
}

// lookup is one run: the socket table, then one walk of the iterator binding every parked
// cookie it found, then one pass over the table that books the cookies two lookups did not
// find. An unavailable iterator, or a walk that fails, is a lookup that found nothing: the
// pass still runs, so parked bytes never pile up. A socket table that cannot be read skips the
// whole run: without it an owner could not be told inbound from earlier, so the cookies wait
// for the next tick and are never labelled on a guess.
func (o *ownerLookup) lookup(now time.Time) {
	if o.open != nil {
		socks, err := o.sockets()
		if err != nil {
			o.socketStreak.fail(o.log, "socket table", err)
			return
		}
		o.socketStreak.ok()
		o.bindFound(socks, now)
	}
	o.runs.Add(1)
	o.miss.Add(uint64(o.pass(now)))
}

// bindFound walks the iterator and binds every record whose cookie is parked. A failed walk is
// one line per streak and yields nothing: the pass that follows books what stays parked.
func (o *ownerLookup) bindFound(socks sockTable, now time.Time) {
	owners, err := o.walk()
	if err != nil {
		o.walkStreak.fail(o.log, "iterator", err)
		return
	}
	o.walkStreak.ok()
	paths := map[uint32]string{} // one /proc lookup per process: a process holds many sockets
	for _, rec := range owners {
		o.bindOne(rec, socks, paths, now)
	}
}

// walk reads the iterator's seq file to the end, which runs the program over every task's open
// files, and gives the owner records.
func (o *ownerLookup) walk() ([]snitchbpf.OwnersOwner, error) {
	rc, err := o.open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return readOwners(bufio.NewReaderSize(rc, walkBufSize))
}

// bindOne binds one record when its owner can be named and its cookie is parked (a cookie that
// is not parks nothing: never seen, claimed by an event, bound already or booked).
func (o *ownerLookup) bindOne(rec snitchbpf.OwnersOwner, socks sockTable, paths map[uint32]string, now time.Time) {
	program, path, exe, ok := o.name(rec, paths)
	if !ok {
		return
	}
	if o.bind(rec.Cookie, program, path, exe, socks.origin(rec.Cookie), now) {
		o.bound.Add(1)
	}
}

// name names a record's owner as an event is named: a configured program by its name, a program
// outside the rules file as "unknown" by its executable path, never an empty program name; exe is
// the record's executable identity (exeToken) for a program outside the rules file only, as on
// an event, so a configured program binds without one whatever its name (even "unknown"). ok
// is false for a record that cannot name one, and its cookie stays parked: the record was read
// without a reference and can be stale for a task that execs or exits mid-walk (task 2.1), so a
// socket without a cookie and a zero identity (a kernel thread) bind nothing. A pid whose
// executable /proc still gives binds, and the path is remembered for the identity; a pid that
// is gone is named by the path remembered for it (an earlier event or lookup saw the
// executable) and binds nothing when there is none: both age to unresolved through the pass.
func (o *ownerLookup) name(rec snitchbpf.OwnersOwner, paths map[uint32]string) (program, path, exe string, ok bool) {
	if rec.Cookie == 0 || rec.Pid == 0 || (rec.ExeIno == 0 && rec.ExeDev == 0) {
		return "", "", "", false
	}
	key := rules.ExeKey{Ino: rec.ExeIno, Dev: rec.ExeDev}
	path, seen := paths[rec.Pid]
	if !seen {
		path = o.exe(rec.Pid)
		paths[rec.Pid] = path
		o.paths.Put(key, path)
	}
	if path == "" {
		path = o.paths.Get(key)
	}
	if path == "" {
		return "", "", "", false
	}
	if snap := o.snap(); snap != nil {
		if n, mapped := snap.res.Names[snap.res.Programs[key]]; mapped {
			return n, path, "", true
		}
	}
	return api.UnknownProgram, path, exeToken(key), true
}

// counters is the status's owners section: a loaded iterator with the daemon's own counts
// (runs of the lookup, cookies bound to an owner), or the reason it is unavailable.
func (o *ownerLookup) counters() *api.ProgramCounters {
	if o.open == nil {
		return &api.ProgramCounters{Reason: o.reason}
	}
	return &api.ProgramCounters{Available: true, Counters: map[string]uint64{"runs": o.runs.Load(), "bound": o.bound.Load()}}
}

// line is the status record's owners fact (Req 5.4): the owner-miss count since the daemon
// started, and whether the iterator is available. A reason is folded to one line here: the
// record carries one line per key and refuses a newline.
func (o *ownerLookup) line() string {
	head := fmt.Sprintf("miss %d since %s; iterator ", o.miss.Load(), o.since.UTC().Format(time.RFC3339))
	if o.open == nil {
		return head + "unavailable: " + strings.ReplaceAll(o.reason, "\n", " ")
	}
	return head + "loaded"
}

// attachOwners is the daemon's owner lookup over the API's table on the real seams, on the
// loader it is given (the daemon's is loadOwners).
func (d *daemon) attachOwners(table *api.Table, since time.Time, load func() (ownersIterator, error)) *ownerLookup {
	return newOwnerLookup(ownerDeps{parked: table.Parked, bind: table.BindOwner, pass: table.LookupPass,
		load: load, sockets: hostSocketTable, snap: d.st.current, exe: exeOf, paths: exePaths, now: time.Now, log: d.log}, since)
}

// ownersLine is the status writer's owners fact: "" when the daemon has no owner lookups
// (byte counting off), so the record omits the key.
func (d *daemon) ownersLine() string {
	if o := d.api.owners; o != nil {
		return o.line()
	}
	return ""
}
