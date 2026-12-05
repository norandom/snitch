package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/jobs"
	"github.com/norandom/snitch/internal/tunnel"
)

// tunnelscan_test.go: the tunnel work runs off the event pump (desktop-split 5.3; 5.1's limits 8
// and 9, 5.2's limit 5): a tick starts a scan and an interface read and never waits for them, one
// of each at a time; the list is reloaded when its stamp changes; and sources that hang stall
// neither the pump, nor a heartbeat beside it, nor the end of the run.

// stall is a gate the hanging sources wait on; the test opens it when it is done.
type stall struct {
	open    chan struct{}
	entered atomic.Int32
}

func newStall(t *testing.T) *stall {
	s := &stall{open: make(chan struct{})}
	t.Cleanup(func() { close(s.open) })
	return s
}

func (s *stall) table() ([]tunnel.Process, error) { s.entered.Add(1); <-s.open; return nil, nil }
func (s *stall) links() ([]tunnel.Link, error)    { s.entered.Add(1); <-s.open; return nil, nil }

// waitFor polls cond until it holds; only a real stall reaches the guard.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("waited 10 s for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// A tick with both sources hanging returns at once, starts one of each, and while they hang a
// later tick starts no second one; the status names work running longer than a scan period.
func TestTickNeverWaitsAndRunsOneOfEach(t *testing.T) {
	rig, s := newTunnelRig(t), newStall(t)
	rig.side.src.Table, rig.side.routes = s.table, tunnel.NewRoutes(tunnel.RouteSources{Route: rig.route, Links: s.links, Now: rig.clock.now})
	for range 3 {
		if err := rig.side.tick(context.Background()); err != nil {
			t.Fatal(err)
		}
		rig.clock.advance(tunnelScanEvery)
	}
	waitFor(t, "the scan and the interface read to start", func() bool { return s.entered.Load() == 2 })
	if p := rig.side.health(rig.clock.now(), nil, nil); len(p) != 3 ||
		p[1] != "a process scan has been running for 30s" || p[2] != "an interface read has been running for 30s" {
		t.Fatalf("health %q", p)
	}
	equal(t, "sources entered", s.entered.Load(), int32(2))
}

// The list is loaded by the first scan and again only when its stamp changes; a scan period
// alone rescans without reloading.
func TestListReloadsOnItsStamp(t *testing.T) {
	rig := newTunnelRig(t)
	tickAndWait := func() {
		t.Helper()
		before := rig.side.newest.Load()
		if err := rig.side.tick(context.Background()); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the scan to publish", func() bool { return rig.side.newest.Load() != before })
		waitFor(t, "the scan to end", func() bool { return rig.side.scanning.running(rig.clock.now()) == 0 })
	}
	tickAndWait()
	equal(t, "loads after the first scan", rig.lists.Load(), int32(1))
	rig.clock.advance(tunnelScanEvery)
	tickAndWait()
	equal(t, "loads after a periodic scan", rig.lists.Load(), int32(1))
	rig.stampV.Store(&opStamp{present: true, size: 12, uid: 0, mode: 0o644})
	tickAndWait() // no period has passed: the stamp alone starts it
	equal(t, "loads after a changed stamp", rig.lists.Load(), int32(2))
}

// The run's jobs with both tunnel sources hanging: a heartbeat-like job keeps beating, a
// pump-like job keeps marking flows (reading the scan the job publishes), and cancelling the
// run ends it.
func TestHangingSourcesStallNeitherPumpNorHeartbeatNorShutdown(t *testing.T) {
	rig, s := newTunnelRig(t), newStall(t)
	rig.scan() // a scan to classify by, then every later one hangs
	rig.side.src.Table = s.table
	rig.side.routes = tunnel.NewRoutes(tunnel.RouteSources{Route: rig.route, Links: s.links, Now: rig.clock.now})
	var beats, marks atomic.Int64
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	flows := tunnelFlows()
	go func() {
		done <- jobs.Run(ctx, rig.side.job(),
			jobs.Every(time.Millisecond, func(context.Context) error { beats.Add(1); return nil }),
			func(ctx context.Context) error {
				for ctx.Err() == nil {
					if ev := rig.side.mark(toEvent(&flows[0], nil, noProc, time.Unix(1, 0), nil), &flows[0]); ev.Tunnel != "" {
						marks.Add(1)
					}
					rig.clock.advance(time.Millisecond)
				}
				return ctx.Err()
			})
	}()
	waitFor(t, "both sources to hang", func() bool { return s.entered.Load() == 2 })
	waitFor(t, "beats and marks while they hang", func() bool { return beats.Load() >= 20 && marks.Load() >= 20 })
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("run ended with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("waited 10 s for the run to end with hanging tunnel sources")
	}
}

// The fan hands one watcher's change to both readers, each once.
func TestChangeFanGivesEachReaderEveryChange(t *testing.T) {
	var pending atomic.Bool
	f := &changeFan{real: func() bool { return pending.Swap(false) }}
	pending.Store(true)
	if !f.forRoutes() || !f.forLinks() || f.forRoutes() || f.forLinks() {
		t.Fatal("a change the route side read reaches the interface read once, and nothing more")
	}
	pending.Store(true)
	if !f.forLinks() || !f.forRoutes() || f.forLinks() || f.forRoutes() {
		t.Fatal("a change the interface read read reaches the route side once, and nothing more")
	}
	if (&changeFan{}).forLinks() {
		t.Fatal("without a watcher the interface read is periodic only")
	}
}

// Scans publish while the pump marks and the status reads: one goroutine ticks (each tick a
// scan period later, so each starts a scan and an interface read when the last ones ended), one
// marks the four flows, one reads the status; the watcher reports changes, so the pump and the
// job hand them to each other through the change fan. Each side waits only for the others to have made
// progress, never for a turn, so their accesses to the published state overlap.
func TestPumpAndStatusReadWhileScansPublish(t *testing.T) {
	rig := newTunnelRig(t)
	rig.churn.Store(true) // the pump's cache and the job's interface read share the watcher's changes
	var scans, marks, reads atomic.Int64
	stop := make(chan struct{})
	done := make(chan struct{}, 3)
	loop := func(n *atomic.Int64, step func()) {
		defer func() { done <- struct{}{} }()
		for {
			select {
			case <-stop:
				return
			default:
				step()
				n.Add(1)
			}
		}
	}
	flows := tunnelFlows()
	go loop(&scans, func() { _ = rig.side.tick(context.Background()); rig.clock.advance(tunnelScanEvery) })
	go loop(&marks, func() {
		for i := range flows {
			rig.side.mark(toEvent(&flows[i], nil, noProc, time.Unix(1, 0), nil), &flows[i])
		}
	})
	go loop(&reads, func() { _ = tunnelLines(rig.side.status()) })
	waitFor(t, "published scans read by the pump and the status", func() bool {
		return rig.tables.Load() >= 20 && scans.Load() >= 50 && marks.Load() >= 50 && reads.Load() >= 50
	})
	close(stop)
	for range 3 {
		<-done
	}
	waitFor(t, "the last scan and read to end", func() bool {
		return rig.side.scanning.running(rig.clock.now()) == 0 && rig.side.refreshing.running(rig.clock.now()) == 0
	})
}
