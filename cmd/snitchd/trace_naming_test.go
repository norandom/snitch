package main

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/contract"
	"github.com/norandom/snitch/internal/contract/contracttest"
)

// trace_naming_test.go: how one ancestor is named (desktop-split 3.2, Req 6.1, 6.2), and the
// order of its sources, pinned: the configured program by the executable identity the kernel
// read for the slot; then the path remembered for that identity; then /proc for the pid, on a
// miss only, remembered afterwards and never for a zero identity; else the pid alone.

// countingProc is a /proc that counts its reads by pid; each answer is a path of its pid, as
// /proc gives for a process that lives.
type countingProc struct {
	asks map[uint32]int
}

func (p *countingProc) read(pid uint32) string {
	if p.asks == nil {
		p.asks = map[uint32]int{}
	}
	p.asks[pid]++
	return p.path(pid)
}

// path is what this /proc answers for pid.
func (p *countingProc) path(pid uint32) string { return "/live/" + fmt.Sprint(pid) }

// An ancestor whose executable the daemon remembers is served from the cache, though it lives,
// and /proc is not asked for its pid: the daemon serves what it remembers for the identity,
// not what /proc says of the pid today (a read is not compared with the identity the kernel
// read).
func TestWithTraceServesARememberedPathWithoutAskingProc(t *testing.T) {
	c := freshPaths(t)
	c.Put(npmExe, "/usr/bin/node")
	c.Put(bashExe, "/usr/bin/bash")
	proc := &countingProc{}
	e := sample()
	withAncestors(&e, false, npm, bash)
	got := withTrace(api.Event{}, &e, nil, proc.read)
	want := []api.TraceStep{stepOf(npm, "", "/usr/bin/node"), stepOf(bash, "", "/usr/bin/bash")}
	if !reflect.DeepEqual(got.Trace, want) || len(proc.asks) != 0 {
		t.Fatalf("trace %+v, /proc asked for %v\nwant %+v and no read", got.Trace, proc.asks, want)
	}
}

// An executable nobody saw is read from /proc once, while the ancestor lives: the path is
// served and remembered, each slot by its own pid. The next event of the same executables asks
// /proc for nothing, whatever pids its slots carry: the remembered paths are served.
func TestWithTraceReadsProcOnceForAnUnseenExecutableAndRemembersIt(t *testing.T) {
	c := freshPaths(t)
	proc := &countingProc{}
	e := sample()
	withAncestors(&e, false, npm, bash, nameless)
	first := withTrace(api.Event{}, &e, nil, proc.read)
	for i, a := range []traceStep{npm, bash, nameless} {
		equal(t, "reads of the first event", proc.asks[a.Pid], 1)
		equal(t, "path served", first.Trace[i].Path, proc.path(a.Pid))
		equal(t, "path remembered", c.Get(keyOf(a)), proc.path(a.Pid))
	}
	next := e // the same executables under other pids
	for i := range next.Trace {
		next.Trace[i].Pid += 100
	}
	second := withTrace(api.Event{}, &next, nil, proc.read)
	equal(t, "pids /proc was asked for, after the second event", len(proc.asks), 3)
	for i, a := range []traceStep{npm, bash, nameless} {
		if want := (api.TraceStep{Pid: int(a.Pid) + 100, Path: proc.path(a.Pid)}); second.Trace[i] != want {
			t.Fatalf("step %d of the second event is %+v, want the remembered path under the new pid %+v", i, second.Trace[i], want)
		}
	}
}

// A zero identity (no executable: a kernel thread, or a record that says nothing) is never
// remembered: a /proc read under it would name every zero-identity slot alike. The path of a
// live ancestor is still served.
func TestWithTraceRemembersNoPathForAZeroIdentity(t *testing.T) {
	c := freshPaths(t)
	e := sample()
	withAncestors(&e, false, traceStep{Pid: 7})
	got := withTrace(api.Event{}, &e, nil, func(uint32) string { return "/bin/tool" })
	equal(t, "the live ancestor's path", got.Trace[0].Path, "/bin/tool")
	equal(t, "paths remembered", c.Len(), 0)
}

// With no snapshot no ancestor has a configured name: the steps carry paths and pids. A nil
// record or delegate is a precondition.
func TestWithTraceWithoutASnapshotNamesByPathAlone(t *testing.T) {
	c := freshPaths(t)
	c.Put(bashExe, "/usr/bin/bash")
	e := sample()
	withAncestors(&e, false, npm, bash)
	got := withTrace(api.Event{}, &e, nil, noProc)
	want := []api.TraceStep{stepOf(npm, "", ""), stepOf(bash, "", "/usr/bin/bash")}
	if !reflect.DeepEqual(got.Trace, want) || got.TraceCut {
		t.Fatalf("trace %+v, cut %v\nwant %+v", got.Trace, got.TraceCut, want)
	}
	contracttest.Panics(t, contract.Precondition, func() { withTrace(api.Event{}, &e, nil, nil) })
	contracttest.Panics(t, contract.Precondition, func() { withTrace(api.Event{}, nil, nil, noProc) })
}

// The configured name is looked up by the identity the kernel read, not by the pid the slot
// carries: an executable outside the loaded programs has none, at any pid.
func TestWithTraceNamesTheProgramByTheSlotIdentity(t *testing.T) {
	freshPaths(t)
	e := sample()
	withAncestors(&e, false, npm, traceStep{Pid: npm.Pid, ExeIno: 999, ExeDev: 8<<20 | 1})
	got := withTrace(api.Event{}, &e, namingSnap(t, namedExe{"npm", npmExe}), noProc)
	if got.Trace[0].Program != "npm" || got.Trace[1].Program != "" {
		t.Fatalf("programs %q and %q for one pid: only the identity the kernel read names one",
			got.Trace[0].Program, got.Trace[1].Program)
	}
}

// FuzzWithTrace: whatever bytes a record holds, naming its trace gives exactly the slots the
// decoder exposed, each step its slot's pid, and never a panic; a record without slots adds no
// fact, whatever its cut flag says. Run: go test -run '^$' -fuzz '^FuzzWithTrace$' -fuzztime 60s
// ./cmd/snitchd/
func FuzzWithTrace(f *testing.F) {
	cutWithoutSlots := sample()
	cutWithoutSlots.TraceCut = 1
	f.Add(rawOf(sample(), 0))
	f.Add(rawOf(cutWithoutSlots, 0))
	f.Add(rawOf(traced(3, true), 0))
	f.Add(rawOf(traced(8, true), 0))
	f.Add(rawOf(traced(255, false), 0))
	snap := fuzzSnap(f)
	exe := func(uint32) string { return "" }
	f.Fuzz(func(t *testing.T, raw []byte) {
		e, err := decodeEvent(raw)
		if err != nil {
			return
		}
		got := withTrace(api.Event{Type: "event"}, &e, snap, exe)
		slots := traceOf(&e)
		if len(got.Trace) != len(slots) || got.TraceCut != (traceCutOf(&e) && len(slots) > 0) {
			t.Fatalf("%d steps for %d slots, cut %v for flag %d", len(got.Trace), len(slots), got.TraceCut, e.TraceCut)
		}
		for i, step := range got.Trace {
			if step.Pid != int(slots[i].Pid) {
				t.Fatalf("step %d is pid %d, the slot's is %d", i, step.Pid, slots[i].Pid)
			}
		}
	})
}
