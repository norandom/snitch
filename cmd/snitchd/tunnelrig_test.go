package main

import (
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	snitchbpf "github.com/norandom/snitch/internal/bpf"
	"github.com/norandom/snitch/internal/tunnel"
)

// tunnelrig_test.go: the fakes of the tunnel tests (desktop-split 5.3). A host with tailscaled
// (pid 77, holding tailscale0, index 5) and a curl; the kernel routes 100.64.0.0/10 into
// tailscale0 and everything else into the uplink, index 2.

var (
	tailscaled = tunnel.Exe{Ino: 500, Dev: 9}
	tsPid      = uint32(77)
	tailnet    = netip.MustParsePrefix("100.64.0.0/10")
)

// tclock is a clock the pump, the job's goroutines and the test read at once.
type tclock struct{ ns atomic.Int64 }

func newTclock() *tclock {
	c := &tclock{}
	c.ns.Store(time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC).UnixNano())
	return c
}
func (c *tclock) now() time.Time          { return time.Unix(0, c.ns.Load()).UTC() }
func (c *tclock) advance(d time.Duration) { c.ns.Add(int64(d)) }

// tunnelRig holds the fakes behind one side; procs, links and the counters may be changed
// between scans by the test's goroutine only.
type tunnelRig struct {
	clock   *tclock
	mu      sync.Mutex
	procs   []tunnel.Process
	tableE  error
	links   []tunnel.Link
	lists   atomic.Int32 // list loads
	stampV  atomic.Pointer[opStamp]
	why     string // the holder probe's answer
	lookups atomic.Int32
	tables  atomic.Int32 // process table reads: one per scan
	churn   atomic.Bool  // the watcher reports a change on every third call
	calls   atomic.Int64
	side    *tunnelSide
}

func newTunnelRig(t *testing.T) *tunnelRig {
	t.Helper()
	r := &tunnelRig{clock: newTclock(), procs: []tunnel.Process{{Pid: tsPid, Path: "/usr/sbin/tailscaled", Tun: []string{"tailscale0"}},
		{Pid: 4242, Path: "/usr/bin/curl"}}, links: []tunnel.Link{{Index: 5, Name: "tailscale0", Kind: tunnel.KindTun}}}
	r.stampV.Store(&opStamp{})
	r.side = buildTunnels(tunnelDeps{src: tunnel.Sources{Table: r.table, Identity: r.identity, Resolve: noResolve},
		route: r.route, links: r.readLinks, changed: r.changed, close: func() {},
		list: func() tunnel.List { r.lists.Add(1); return tunnel.List{} }, stamp: func() opStamp { return *r.stampV.Load() },
		holders: func() string { return r.why }, now: r.clock.now})
	r.side.gate.wait = time.Minute // the fake answers at once; the gate's own tests time it out
	return r
}

func (r *tunnelRig) table() ([]tunnel.Process, error) {
	r.tables.Add(1)
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]tunnel.Process(nil), r.procs...), r.tableE
}

func (r *tunnelRig) readLinks() ([]tunnel.Link, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]tunnel.Link(nil), r.links...), nil
}

func (r *tunnelRig) identity(p tunnel.Process) (tunnel.Exe, error) {
	if p.Pid == tsPid {
		return tailscaled, nil
	}
	return tunnel.Exe{Ino: 100, Dev: 8<<20 | 1}, nil // the sample event's curl
}

func (r *tunnelRig) changed() bool { return r.churn.Load() && r.calls.Add(1)%3 == 0 }

func noResolve(string) (tunnel.Resolved, error) { return tunnel.Resolved{}, errors.New("no list") }

func (r *tunnelRig) route(a netip.Addr) (int32, error) {
	r.lookups.Add(1)
	if tailnet.Contains(a) {
		return 5, nil
	}
	return 2, nil
}

// scan runs one scan and one interface read on the test's goroutine.
func (r *tunnelRig) scan() {
	r.side.runScan(r.side.loaded.Load() == nil)
	r.side.routes.Refresh()
}

// flow is the sample event changed into a flow of exe and pid to addr:port over proto.
func flow(exe tunnel.Exe, pid uint32, addr string, proto uint8, port uint16, verdict uint8) snitchbpf.SnitchEvent {
	e := sample()
	e.ExeIno, e.ExeDev, e.Pid, e.Proto, e.Dport, e.Verdict = exe.Ino, exe.Dev, pid, proto, port, verdict
	a := netip.MustParseAddr(addr)
	e.Family, e.Addr = 2, [16]byte{}
	copy(e.Addr[:], a.AsSlice())
	return e
}

// The four flows of the tests: the carrier's transport and DNS, an application's inner flow and
// its ordinary one, with four of the kernel's verdicts.
func tunnelFlows() []snitchbpf.SnitchEvent {
	curl := tunnel.Exe{Ino: 100, Dev: 8<<20 | 1}
	return []snitchbpf.SnitchEvent{
		flow(tailscaled, tsPid, "203.0.113.9", 17, 41641, 0),  // transport, allow-monitor
		flow(curl, 4242, "100.100.1.2", 6, 443, 3),            // inner, deny-default
		flow(curl, 4242, "1.1.1.1", 6, 443, 1),                // ordinary, allow-rule
		flow(tailscaled, tsPid, "100.100.100.100", 17, 53, 2), // ordinary: a carrier's DNS, deny-rule
	}
}
