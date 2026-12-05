// tunnelscan.go: the tunnel classification's work off the event pump (desktop-split 5.3). One
// job ticks every filePollPeriod; a tick only decides and starts work, and never waits for it:
// the process scan (tunnel.Scan over /proc, with the operator's list) and the interface read
// (Routes.Refresh, a link dump) each run in a goroutine of their own, at most one of each at a
// time. Their results reach the pump through atomic pointers, so the pump never waits for them.
// 5.1's note says a hostile tun holder can make the scan's close or ioctl block without bound,
// and a link dump can wait on the kernel's routing lock: a stuck scan or read stays stuck alone,
// the next one of its kind does not start while it runs, and the status says how long it has run
// (tunnelfacts.go, health). The heartbeat is its own job and shares no lock with any of this.
//
// The list file is stamped on every tick, as the operator file is (apioperator.go): a change in
// presence, inode, size, mtime, owner or mode starts a scan that reloads it; otherwise a scan
// starts every tunnelScanEvery. A route, rule or link notification starts an interface read at
// the next tick, and one runs every tunnelScanEvery regardless.
//
// Fail-safe implications: none on kernel egress. The scan reads /proc and one file, the
// interface read asks the kernel for links; neither writes anything, and a tick never fails, so a
// failure cannot end the run. At shutdown the job returns with its context whatever its
// goroutines are doing. A goroutine stuck in a system call in uninterruptible sleep can delay the
// process's exit; fail-safe 3 holds all the same, since the heartbeat job has stopped writing and
// the kernel program allows everything once the heartbeat is 15 s old.
package main

import (
	"context"
	"io"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/norandom/snitch/internal/jobs"
	"github.com/norandom/snitch/internal/rules"
	"github.com/norandom/snitch/internal/tunnel"
)

// scanResult is one finished process scan, immutable once published.
type scanResult struct {
	state    *tunnel.State
	at       time.Time // when the scan started
	complete bool      // the process table was read whole: no ErrPartial, no failure
	holders  string    // "" when the daemon has what the tun holder check needs, else why not
}

// tunnelSide is the daemon's tunnel classification: the route side, the scans, and the job's
// own bookkeeping. newest and good are read by the pump and the status, written by the scans.
type tunnelSide struct {
	routes  *tunnel.Routes
	gate    *routeGate
	fan     *changeFan
	src     tunnel.Sources
	perScan func(tunnel.Sources) (tunnel.Sources, func()) // one scan's sources from src, and their end; nil: src
	list    func() tunnel.List                            // loads the operator's list
	stamp   func() opStamp                                // the list file's stamp
	holders func() string                                 // the privilege probe (holderProbe)
	now     func() time.Time
	close   func() // the route watcher's close

	newest, good         atomic.Pointer[scanResult]
	loaded               atomic.Pointer[tunnel.List]
	scanning, refreshing flight

	// the job's own state: touched by the job's goroutine alone
	lastStamp             opStamp
	lastScan, lastRefresh time.Time
	refreshDue            bool
}

// flight runs one piece of work at a time in a goroutine of its own; since is when the running
// one started, nil while none runs.
type flight struct{ since atomic.Pointer[time.Time] }

// start runs work unless one is running; it reports whether it started.
func (f *flight) start(now time.Time, work func()) bool {
	if !f.since.CompareAndSwap(nil, &now) {
		return false
	}
	go func() {
		defer f.since.Store(nil)
		work()
	}()
	return true
}

// running is how long the running work has run; 0 when none runs.
func (f *flight) running(now time.Time) time.Duration {
	if s := f.since.Load(); s != nil {
		return now.Sub(*s)
	}
	return 0
}

// job ticks at once, so the first scan and interface read start with the daemon, then every
// filePollPeriod; it closes the route watcher when it ends.
func (t *tunnelSide) job() jobs.Job {
	return func(ctx context.Context) error {
		defer t.close()
		_ = t.tick(ctx)
		return jobs.Every(filePollPeriod, t.tick)(ctx)
	}
}

// tick starts a scan when the list file changed or a scan period passed, and an interface read
// when a change was seen or a period passed; work that cannot start because its last run is
// still running is started by a later tick.
func (t *tunnelSide) tick(context.Context) error {
	now, stamp := t.now(), t.stamp()
	if stamp != t.lastStamp || now.Sub(t.lastScan) >= tunnelScanEvery {
		reload := stamp != t.lastStamp || t.loaded.Load() == nil
		if t.scanning.start(now, func() { t.runScan(reload) }) {
			t.lastStamp, t.lastScan = stamp, now
		}
	}
	t.refreshDue = t.fan.forLinks() || t.refreshDue
	if t.refreshDue || now.Sub(t.lastRefresh) >= tunnelScanEvery {
		if t.refreshing.start(now, t.routes.Refresh) {
			t.refreshDue, t.lastRefresh = false, now
		}
	}
	return nil
}

// runScan is one scan: the list reloaded when asked, the scan's own sources from perScan (ended
// when the scan returns), the process table read once through a wrapper that keeps its error, and
// the result published; a complete one also as the last good.
func (t *tunnelSide) runScan(reload bool) {
	if reload {
		l := t.list()
		t.loaded.Store(&l)
	}
	var list tunnel.List
	if l := t.loaded.Load(); l != nil {
		list = *l
	}
	src := t.src
	if t.perScan != nil {
		var done func()
		src, done = t.perScan(src)
		defer done()
	}
	var tableErr error
	read := src.Table
	src.Table = func() ([]tunnel.Process, error) {
		procs, err := read()
		tableErr = err
		return procs, err
	}
	r := &scanResult{at: t.now(), holders: t.holders()}
	r.state = tunnel.Scan(src, list)
	r.complete = tableErr == nil
	t.newest.Store(r)
	if r.complete {
		t.good.Store(r)
	}
}

// holderProbe says why the daemon cannot recognise a tun holder ("" when it can): the check
// (internal/tunnel netns.go) takes a duplicate of the holder's descriptor with pidfd_getfd, which
// needs CAP_SYS_PTRACE for another user's or a non-dumpable process and is refused to everyone
// under Yama's ptrace_scope 3, and asks the device's namespace with an ioctl that needs
// CAP_NET_ADMIN. read is os.ReadFile in the daemon.
func holderProbe(read func(string) ([]byte, error)) string {
	b, err := read("/proc/self/status")
	if err != nil {
		return "capabilities not read: " + err.Error()
	}
	eff, ok := capEff(string(b))
	if !ok {
		return "capabilities not read: no CapEff line"
	}
	var missing []string
	for _, c := range []struct {
		bit  uint
		name string
	}{{19, "CAP_SYS_PTRACE"}, {12, "CAP_NET_ADMIN"}} {
		if eff&(1<<c.bit) == 0 {
			missing = append(missing, c.name)
		}
	}
	if len(missing) > 0 {
		return "the daemon lacks " + strings.Join(missing, " and ")
	}
	if b, err := read("/proc/sys/kernel/yama/ptrace_scope"); err == nil && strings.TrimSpace(string(b)) == "3" {
		return "Yama ptrace_scope 3 lets no process take another's descriptors"
	}
	return ""
}

// capEff is the effective capability set of a /proc/<pid>/status text.
func capEff(status string) (uint64, bool) {
	for _, line := range strings.Split(status, "\n") {
		if v, ok := strings.CutPrefix(line, "CapEff:"); ok {
			n, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return n, err == nil
		}
	}
	return 0, false
}

// scanIdentities gives each scan its Identity and Resolve over the rules package's identity of an
// executable (the key the kernel puts on events), made new for the scan by rules.ScanIdentity:
// the scan opens /proc/self/mountinfo at most once and reads each row at most once, where the
// identity of each listed path and of each process the scan checks opened it and read it up to the
// row of its mount, or to its end for a mount it has no row for. The table is closed when the scan
// ends and is not used by another scan; the files themselves are opened on every scan as before.
// A table that cannot be read makes the identities that need it errors: such a path entry is
// unresolved and such a process is no carrier, so its flows are ordinary.
func scanIdentities(procRoot string, warn func(string), open func() (io.ReadCloser, error)) func(tunnel.Sources) (tunnel.Sources, func()) {
	return func(src tunnel.Sources) (tunnel.Sources, func()) {
		identity, done := rules.ScanIdentity(warn, open)
		exe := func(p string) (tunnel.Exe, error) { k, err := identity(p); return tunnel.Exe(k), err }
		src.Identity, src.Resolve = tunnel.ProcIdentity(procRoot, exe), tunnel.ResolvePlain(exe)
		return src, done
	}
}

// newTunnels is the classification over the real sources: /proc, an identity per scan
// (scanIdentities), the operator's list, the kernel's routes and links. A route watcher that
// cannot be opened leaves the route side without one (its facts say so, and every inner answer
// then costs a lookup).
func newTunnels(log func(string)) *tunnelSide {
	src := tunnel.Sources{Table: tunnel.ProcTable(tunnel.ProcReader{Root: "/proc", Open: tunnel.OpenHolder, Now: time.Now})}
	changed, closeFn, err := tunnel.RouteChanges()
	if err != nil {
		changed, closeFn = nil, func() {}
	}
	return buildTunnels(tunnelDeps{src: src, perScan: scanIdentities("/proc", log, rules.OpenMountinfo), route: tunnel.LookupRoute,
		links: tunnel.ReadLinks, changed: changed, close: closeFn, now: time.Now, holders: func() string { return holderProbe(os.ReadFile) },
		list:  func() tunnel.List { return tunnel.LoadList(tunnelListPath, tunnel.OpenList) },
		stamp: func() opStamp { return (&operatorWatch{path: tunnelListPath, stat: os.Stat}).stamp() }})
}
