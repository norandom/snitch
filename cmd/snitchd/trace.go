// trace.go: the process trace on the wire (desktop-split 3.2, Req 6.1-6.3, 6.6).
//
// What it does. The kernel can record on an event the ancestors of the connecting process
// (decode.go: traceOf, raw slots of a process id and an executable identity). This file names
// them by that identity: the loaded programs give an ancestor its configured name, the daemon's
// path cache (pathcache.go) the path remembered for its executable, and /proc the path of an
// executable the daemon does not remember yet, while the ancestor lives. An ancestor the daemon
// remembers is still named after it exited (6.2). The named trace is one optional fact of an API
// event, with a flag for a chain the kernel cut at its fixed depth (6.3).
//
// Fail-safe implications. The trace informs only (6.5): no rule, no verdict and no mode reads
// it, and it is named after the kernel decided. A failure to name an ancestor costs that name,
// never the event, and an event without a trace is served as without this file. Nothing here
// can make the daemon exit, deny or change a mode.
package main

import (
	"github.com/norandom/snitch/internal/api"
	snitchbpf "github.com/norandom/snitch/internal/bpf"
	"github.com/norandom/snitch/internal/contract"
	"github.com/norandom/snitch/internal/rules"
)

// withTrace gives ev the trace the kernel recorded on the record behind it: each ancestor
// named, and the cut flag when the chain goes on above the last slot (6.1-6.3). A record
// without slots is an event without a trace (6.6): ev is returned as it is, whatever the cut
// flag says, because a flag about a trace that is not there is no fact a client could show.
func withTrace(ev api.Event, e *snitchbpf.SnitchEvent, snap *snapshot, exe func(uint32) string) api.Event {
	contract.Require(e != nil && exe != nil, "withTrace needs the record and the /proc delegate")
	slots := traceOf(e)
	if len(slots) == 0 {
		return ev
	}
	ev.Trace = make([]api.TraceStep, len(slots))
	for i, s := range slots {
		ev.Trace[i] = ancestor(s, snap, exe)
	}
	ev.TraceCut = traceCutOf(e)
	return ev
}

// ancestor names one ancestor. Program is the configured name when the loaded programs map the
// executable identity the kernel read for the slot, else none: it is that identity's name,
// whatever pid the slot carries. Path is what the daemon remembers for the identity, when it
// remembers something (the ancestor may have exited: 6.2); a remembered path costs no read of
// /proc. On a miss /proc is asked for the pid; while the ancestor lives it answers, and what it
// gives is served and remembered for the identity (pathCache.Put refuses a zero identity, so
// nothing is remembered for one). A read that fails remembers nothing: a slot for an ancestor
// already gone that nobody saw costs one failing readlink per event, and nothing names its step
// beyond its pid and a configured name. A zero identity costs one readlink per event the same
// way, its path served for that event alone. What /proc says of a pid is not compared with the
// slot's identity (the limit recorded for exePath): a pid reused, or an ancestor that exec'd,
// between the kernel's decision and the read gives the step the path of another executable,
// which stays remembered for the identity until a later successful lookup of it. Nobody able
// to name it leaves the pid alone: nothing is invented.
func ancestor(s traceStep, snap *snapshot, exe func(uint32) string) api.TraceStep {
	key := rules.ExeKey{Ino: s.ExeIno, Dev: s.ExeDev}
	step := api.TraceStep{Pid: int(s.Pid)}
	if snap != nil {
		step.Program = snap.res.Names[snap.ent.Programs[key]]
	}
	if step.Path = exePaths.Get(key); step.Path != "" {
		return step
	}
	if p := exe(s.Pid); p != "" {
		exePaths.Put(key, p)
		step.Path = p
	}
	return step
}
