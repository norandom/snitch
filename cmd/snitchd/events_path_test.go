package main

import (
	"os"
	"strings"
	"testing"

	"github.com/norandom/snitch/internal/api"
	snitchbpf "github.com/norandom/snitch/internal/bpf"
	"github.com/norandom/snitch/internal/rules"
)

// events_path_test.go: the pump's one path resolution (desktop-split 2.4, Req 5.1). An event of
// a program outside the rules file carries its path from the kernel, the live process or the
// path cache, and stays "unknown" with it on the wire; with no path from any source it keeps its
// process name.

// gonePid is above pid_max (2^22): no process can have it, so /proc/<pid>/exe does not exist and
// the pump's own /proc delegate fails for it, as for a process that exited.
const gonePid = 1<<22 + 1

// freshPaths gives the daemon's path cache (the one the pump reads) an empty state for the test,
// and puts the daemon's own back when the test ends.
func freshPaths(t *testing.T) *pathCache {
	t.Helper()
	old := exePaths
	exePaths = newPathCache(pathCacheLimit)
	t.Cleanup(func() { exePaths = old })
	return exePaths
}

// pumpRig collects what onRecord emits to the API and sinks into the learner.
type pumpRig struct {
	events []api.Event
	obs    []rules.Observation
}

// newPumpRig is onRecord's daemon: a snapshot naming curl, an emitter and a learning sink.
func newPumpRig(t *testing.T) (*daemon, *pumpRig) {
	t.Helper()
	r := &pumpRig{}
	d := &daemon{log: func(string) {}}
	d.emit = func(e api.Event) { r.events = append(r.events, e) }
	d.sink = func(o rules.Observation) { r.obs = append(r.obs, o) }
	d.st.publish(fakeSnap(t))
	return d, r
}

// unknown is the sample event as a program outside the rules file: no program id, monitor mode.
func unknown() snitchbpf.SnitchEvent {
	e := sample()
	e.Program, e.Rule, e.Verdict = 0, 0, 0
	return e
}

// noKernelPath makes the event one the kernel wrote no path for, from a process that is gone.
func noKernelPath(e *snitchbpf.SnitchEvent) {
	e.Path, e.Pid = [256]int8{}, gonePid
}

// carried fails unless the event carries the given program, path and process name.
func carried(t *testing.T, e api.Event, program, path, comm string) {
	t.Helper()
	equal(t, "program", e.Program, program)
	equal(t, "path", e.Path, path)
	equal(t, "process name", e.Comm, comm)
}

// A process that exited before the daemon handled its event keeps the path remembered for its
// executable: on the wire "unknown" with that path and its process name, in the learned
// observation and on the log line alike.
func TestOnRecordGivesAGoneProcessThePathRememberedForItsExecutable(t *testing.T) {
	c := freshPaths(t)
	d, r := newPumpRig(t)
	e := unknown()
	noKernelPath(&e)
	if p := exeOf(e.Pid); p != "" {
		t.Fatalf("/proc/%d/exe exists, the fixture's pid is not gone: %q", e.Pid, p)
	}
	c.Put(exeKeyOf(&e), "/tmp/curl-copy")
	d.onRecord(rawOf(e, 0))
	carried(t, r.events[0], "unknown", "/tmp/curl-copy", "curl")
	equal(t, "observations", len(r.obs), 1)
	equal(t, "the observation's path", r.obs[0].Path, "/tmp/curl-copy")
	equal(t, "the observation's program", r.obs[0].Program, "")
	line := describe(&e, fakeSnap(t), noProc, "")
	if !strings.Contains(line, "program /tmp/curl-copy (unknown)") {
		t.Fatalf("the log line names it by the remembered path: %q", line)
	}
}

// The kernel's path on an event and a path /proc gives for a live process are the event's and
// are remembered for the executable's identity; the next event of that executable, from a
// process that is gone, gets the remembered path.
func TestOnRecordRemembersTheKernelPathAndTheProcPath(t *testing.T) {
	c := freshPaths(t)
	d, r := newPumpRig(t)
	e := unknown()
	d.onRecord(rawOf(e, 0))
	carried(t, r.events[0], "unknown", "/usr/bin/curl", "curl")
	equal(t, "the kernel's path, remembered", c.Get(exeKeyOf(&e)), "/usr/bin/curl")
	noKernelPath(&e)
	d.onRecord(rawOf(e, 0))
	carried(t, r.events[1], "unknown", "/usr/bin/curl", "curl")
	live := unknown() // this test's own process: /proc has it
	live.Path, live.Pid, live.ExeIno = [256]int8{}, uint32(os.Getpid()), 4242
	self := exeOf(uint32(os.Getpid()))
	d.onRecord(rawOf(live, 0))
	if self == "" {
		t.Fatalf("/proc/%d/exe is not readable in the test", os.Getpid())
	}
	carried(t, r.events[2], "unknown", self, "curl")
	equal(t, "the path /proc gave, remembered", c.Get(exeKeyOf(&live)), self)
	live.Pid = gonePid
	d.onRecord(rawOf(live, 0))
	carried(t, r.events[3], "unknown", self, "curl")
}

// With no path from any source the event keeps an empty path and its process name (the kernel's
// no_exe counter counts it; the clients label it unidentified), and a program the rules file
// names keeps its name with no path.
func TestOnRecordKeepsTheProcessNameWhenNoPathExists(t *testing.T) {
	freshPaths(t)
	d, r := newPumpRig(t)
	e := unknown()
	noKernelPath(&e)
	d.onRecord(rawOf(e, 0))
	carried(t, r.events[0], "unknown", "", "curl")
	equal(t, "the observation's path", r.obs[0].Path, "")
	equal(t, "the observation's identity", r.obs[0].Exe, rules.ExeKey{Ino: 100, Dev: 8<<20 | 1})
	mapped := sample() // curl, which the rules file names
	mapped.Rule, mapped.Verdict = 0, 0
	noKernelPath(&mapped)
	d.onRecord(rawOf(mapped, 0))
	carried(t, r.events[1], "curl", "", "curl")
	equal(t, "the observation's path", r.obs[1].Path, "")
	equal(t, "the observation's program", r.obs[1].Program, "curl")
}

// onceExe reads /proc once per event however many times the path is asked for, and keeps
// answering what that one read gave.
func TestOnceExeReadsProcOncePerEvent(t *testing.T) {
	reads := 0
	exe := onceExe(func(pid uint32) string { reads++; return "/bin/once" })
	first, second := exe(7), exe(7)
	equal(t, "the first answer", first, "/bin/once")
	equal(t, "the second answer", second, "/bin/once")
	equal(t, "reads of /proc for the event", reads, 1)
	gone := onceExe(noProc)
	equal(t, "a process gone at the one read", gone(7), "")
	equal(t, "stays gone for the event", gone(7), "")
}
