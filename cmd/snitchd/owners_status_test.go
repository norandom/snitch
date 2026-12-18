package main

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	snitchbpf "github.com/norandom/snitch/internal/bpf"
	"github.com/norandom/snitch/internal/contract"
	"github.com/norandom/snitch/internal/contract/contracttest"
	"github.com/norandom/snitch/internal/jobs"
)

// desktop-split 2.3: the owner lookups as the operator sees them: the status's owners section,
// owner_miss served in place of the kernel's slot, the status record's line, the job under the
// daemon's one runner, and the iterator that could not be loaded.

// equal fails naming what when got differs from want.
func equal[T comparable](t *testing.T, what string, got, want T) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: got %v, want %v", what, got, want)
	}
}

// logged fails unless logs holds exactly want.
func logged(t *testing.T, logs []string, want ...string) {
	t.Helper()
	if !slices.Equal(logs, want) {
		t.Fatalf("logs %q, want %q", logs, want)
	}
}

const loadReason = "load program: operation not permitted"

// An iterator that cannot be loaded: one line when it is loaded, the section and the status
// line say unavailable with the reason, no walk and no dump is ever tried, and the pass still
// runs: parked cookies drain after two of them (the table alone never ages them, task 2.2) and
// each one booked is a miss. Logged once, however many ticks follow.
func TestOwnerLookupUnavailableIteratorDrainsParkedCookies(t *testing.T) {
	r := newOwnersRig(t)
	r.loadErr = errors.New(loadReason)
	r.build()
	logged(t, r.logs, "owners iterator unavailable: "+loadReason)
	if c := r.o.counters(); c.Available || c.Reason != loadReason || c.Counters != nil {
		t.Fatalf("the section must be unavailable with the reason and no maps: %+v", c)
	}
	equal(t, "status line", r.o.line(), "miss 0 since "+t0.Format(time.RFC3339)+"; iterator unavailable: "+loadReason)
	r.table.AddBytes(7, 100, r.clock)
	r.table.AddBytes(8, 50, r.clock)
	r.tick(0)
	r.parked(2)
	r.tick(10 * time.Second)
	r.parked(0)
	if e := r.row(api.UnknownProgram, "", api.OriginUnresolved); e == nil || e.BytesSent != 150 {
		t.Fatalf("the unresolved row must hold the parked bytes: %+v", r.rows)
	}
	r.counts(2, 0, 2)
	equal(t, "walks", r.walks, 0)
	equal(t, "dumps", r.dumps, 0)
	logged(t, r.logs, "owners iterator unavailable: "+loadReason)
	equal(t, "status line", r.o.line(), "miss 2 since "+t0.Format(time.RFC3339)+"; iterator unavailable: "+loadReason)
}

// A loaded iterator: the section is available with the daemon's own counts, the line says
// loaded, and a reason that spans lines is folded into the one line the record can carry.
func TestOwnerLookupSectionAndLineOfALoadedIterator(t *testing.T) {
	r := newOwnersRig(t)
	r.table.AddBytes(9, 1, r.clock)
	r.tick(0)
	r.tick(10 * time.Second)
	want := &api.ProgramCounters{Available: true, Counters: map[string]uint64{"runs": 2, "bound": 0}}
	if got := r.o.counters(); got.Available != want.Available || !mapsEqual(got.Counters, want.Counters) {
		t.Fatalf("section %+v, want %+v", got, want)
	}
	if got, want := r.o.line(), "miss 1 since "+t0.Format(time.RFC3339)+"; iterator loaded"; got != want {
		t.Fatalf("status line %q, want %q", got, want)
	}
	r.loadErr = errors.New("load program:\n\tverifier rejects it")
	r.build()
	if got := r.o.line(); strings.Contains(got, "\n") || !strings.HasSuffix(got, "verifier rejects it") {
		t.Fatalf("a reason is folded into the status line: %q", got)
	}
}

func mapsEqual(a, b map[string]uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// owner_miss is the daemon's count, served in the egress counters in place of what the kernel's
// reserved slot reads, with the owners section beside it; without owner lookups the count is
// zero and the section is absent on the wire.
func TestFactsServeTheDaemonsOwnerMissAndOwnersSection(t *testing.T) {
	var logs []string
	d := newAPIDaemon(t, sourceFlag, &logs)
	d.api.egressStats = perCPU // the kernel's slot 8 would read 163
	r := newOwnersRig(t)
	r.table.AddBytes(9, 1, r.clock)
	r.tick(0)
	r.tick(10 * time.Second)
	d.api.owners = r.o
	got := d.facts().Counters
	if v := got.Egress.Counters["owner_miss"]; v != 1 {
		t.Fatalf("owner_miss served as %d, the daemon's count is 1 and the slot reads 163: %+v", v, got.Egress)
	}
	if got.Egress.Counters["decisions"] != 3 || len(got.Egress.Counters) != 5 || !got.Owners.Available {
		t.Fatalf("the kernel's own counters stay, the owners section rides along: %+v", got)
	}
	d.api.owners = nil
	got = d.facts().Counters
	if got.Owners != nil || got.Egress.Counters["owner_miss"] != 0 {
		t.Fatalf("without owner lookups: %+v", got)
	}
}

// The status record carries the owners fact from its delegate and omits it without one; the
// daemon's own delegate is empty without owner lookups.
func TestStatusWriterCarriesTheOwnersFact(t *testing.T) {
	x := newStatusFixture()
	if got := x.w.record(); got.Owners != "" {
		t.Fatalf("no delegate, no fact: %q", got.Owners)
	}
	x.w.owners = func() string { return "miss 3 since 2026-11-29T10:00:00Z; iterator loaded" }
	if got := x.w.record(); got.Owners != "miss 3 since 2026-11-29T10:00:00Z; iterator loaded" {
		t.Fatalf("record owners %q", got.Owners)
	}
	d := &daemon{}
	if got := d.ownersLine(); got != "" {
		t.Fatalf("a daemon without owner lookups has no owners line: %q", got)
	}
	d.api.owners = newOwnersRig(t).o
	if got, want := d.ownersLine(), d.api.owners.line(); got != want {
		t.Fatalf("daemon owners line %q, want the lookup's %q", got, want)
	}
}

// The wiring: with the API on, the owner lookup is built wherever the sweep runs (byte
// counting on: the loader is called once) and nowhere else (counting off: no lookup, no loader
// call, no job); and a bounded -duration run's job list carries the lookup's job beside the
// sweep's, registered through this spec's list. The loader is a stub: no test loads a kernel
// object. Each daemon's listener is closed by ending its server job.
func TestOwnerJobsAreWiredWhereTheSweepRuns(t *testing.T) {
	loads, previousLoader := 0, loadOwners
	loadOwners = func() (ownersIterator, error) { loads++; return ownersIterator{}, errors.New("stub") }
	defer func() { loadOwners = previousLoader }()
	bounded := func(api string, counting bool, logs *[]string) *daemon {
		return &daemon{cfg: config{api: api, duration: time.Second, source: sourceFlag},
			log: func(m string) { *logs = append(*logs, m) }, counting: counting}
	}
	var offLogs, onLogs, bareLogs []string
	sock := filepath.Join(t.TempDir(), "run", "api.sock")
	bare := len(bounded("", false, &bareLogs).jobList()) // the jobs before the API's and after them
	off, on := bounded(sock, false, &offLogs), bounded(sock, true, &onLogs)
	offJobs, offLoads := off.jobList(), loads // the counting-off list first, then the loader count
	onJobs := on.jobList()
	endServerJobs(t, bare, offJobs, onJobs)
	// counting off: no lookup, no loader call, no job, no line
	if off.api.owners != nil || on.api.owners == nil {
		t.Fatalf("the owner lookup exists with byte counting on only: off %+v, on %+v", off.api.owners, on.api.owners)
	}
	equal(t, "loader calls with counting off", offLoads, 0)
	equal(t, "owner jobs with counting off", len(off.ownerJobs()), 0)
	logged(t, offLogs)
	// counting on: one loader call, its line, the lookup's job and the sweep's
	equal(t, "loader calls with counting on", loads, 1)
	equal(t, "owner jobs with counting on", len(on.ownerJobs()), 1)
	equal(t, "sweep jobs with counting on", len(on.sweepJobs()), 1)
	logged(t, onLogs, "owners iterator unavailable: stub")
	if extra := len(onJobs) - len(offJobs); extra != 2 {
		t.Fatalf("a bounded run's list grows by the sweep's job and the owner's, got %d", extra)
	}
	if api := len(offJobs) - bare; api != 3 { // the tunnel classification's job is the API's too (jobs_split.go)
		t.Fatalf("the API adds its listener's job, the operator file's and the tunnel job, got %d", api)
	}
}

// endServerJobs runs each list's server job (the API's first, right after the base jobs) under
// a cancelled context, which closes the listener the list was built with.
func endServerJobs(t *testing.T, base int, lists ...[]jobs.Job) {
	t.Helper()
	for _, js := range lists {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- js[base](ctx) }()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("the server job ends with its context, got %v", err)
		}
	}
}

// The job's period is the rate: on the real clock, nothing is looked up before lookupEvery has passed.
func TestOwnerLookupJobWaitsItsPeriod(t *testing.T) {
	r := newOwnersRig(t)
	r.o.now = time.Now
	r.table.AddBytes(9, 1, r.clock)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if err := r.o.job()(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the job ends with the context, got %v", err)
	}
	if r.walks != 0 || r.dumps != 0 || r.passes != 0 {
		t.Fatalf("a run before the period: walks %d dumps %d passes %d", r.walks, r.dumps, r.passes)
	}
}

// Design "Contracts": the ticks take the table's lock like every other writer while the status reads
// the counts (run under -race): nothing is parked or bound twice, and no read races a write. The ticker
// runs a fixed number of ticks (two with work, the rest idle), each behind a handshake that every reader
// has read since the previous tick, then yields once more, so at one processor too each reader reads
// before the tick's first write, unordered with it. Nothing waits on time; only a stall reaches the guard.
func TestOwnerLookupTicksWhileTheStatusReadsIt(t *testing.T) {
	r := newOwnersRig(t)
	r.yield(snitchbpf.OwnersOwner{Cookie: 5, ExeIno: 7, ExeDev: 1, Pid: 1}, snitchbpf.OwnersOwner{Cookie: 6, ExeIno: 8, ExeDev: 1, Pid: 2})
	r.exe = map[uint32]string{1: "/usr/bin/curl", 2: "/bin/other"}
	for c := uint64(5); c <= 104; c++ {
		r.table.AddBytes(c, 1, r.clock)
	}
	const ticks, stallAfter = 8, 30 * time.Second
	var reads [3]atomic.Int64 // each reader's count of reads: the ticker's handshake
	done, finished := make(chan struct{}), make(chan struct{})
	go func() { // the one goroutine that ticks; the clock is its own
		defer close(finished)
		for i := int64(1); i <= ticks; i++ {
			for min(reads[0].Load(), reads[1].Load(), reads[2].Load()) < i {
				runtime.Gosched() // the readers get the processor, one or many
			}
			runtime.Gosched() // past the handshake: each reader reads once before this tick's first write
			r.clock = r.clock.Add(lookupEvery)
			if err := r.o.tick(context.Background()); err != nil {
				t.Errorf("tick: %v", err)
			}
		}
	}()
	var readers sync.WaitGroup
	for i := range reads {
		readers.Go(statusReader(r, &reads[i], done))
	}
	select {
	case <-finished:
	case <-time.After(stallAfter):
		t.Errorf("the ticker is still inside its %d ticks after %v (runs %d, bound %d): a tick that never completes while the status reads",
			ticks, stallAfter, r.o.runs.Load(), r.o.bound.Load())
	}
	close(done)
	readers.Wait()
	r.parked(0)
	if o := r.o; o.bound.Load() != 2 || o.miss.Load() != 98 {
		t.Fatalf("bound %d miss %d, want 2 and 98", o.bound.Load(), o.miss.Load())
	}
}

// statusReader is one reader of the status while the ticks run, as the status reply reads it: each read
// counts for the ticker's handshake and yields (one processor interleaves it too); done ends it.
func statusReader(r *ownersRig, reads *atomic.Int64, done <-chan struct{}) func() {
	return func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			_, _ = r.o.counters(), r.o.line()
			reads.Add(1)
			runtime.Gosched()
		}
	}
}

// Design "Contracts": every delegate and the start time are required; a load that fails is an
// operator condition, not a violation: one line, and the lookup works without the iterator.
func TestOwnerLookupContracts(t *testing.T) {
	noop := func() (ownersIterator, error) { return ownersIterator{}, errors.New("unavailable") }
	full := ownerDeps{parked: func() int { return 0 }, bind: func(uint64, string, string, string, string, time.Time) bool { return false },
		pass: func(time.Time) int { return 0 }, load: noop, sockets: func() (sockTable, error) { return sockTable{}, nil },
		snap: func() *snapshot { return nil }, exe: func(uint32) string { return "" }, now: time.Now, log: func(string) {}}
	contracttest.Panics(t, contract.Precondition, func() { newOwnerLookup(ownerDeps{}, t0) })
	contracttest.Panics(t, contract.Precondition, func() { newOwnerLookup(full, time.Time{}) })
	var logs []string
	full.log = func(m string) { logs = append(logs, m) }
	if o := newOwnerLookup(full, t0); o.open != nil || o.reason != "unavailable" || len(logs) != 1 {
		t.Fatalf("a failed load builds an unavailable lookup: %+v logs %q", o, logs)
	}
}
