package main

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/norandom/snitch/internal/api"
	snitchbpf "github.com/norandom/snitch/internal/bpf"
	"github.com/norandom/snitch/internal/rules"
)

// trace_test.go: the pump names the trace's ancestors and serves the trace (desktop-split 3.2,
// Req 6.1-6.3, 6.6): a named trace for ancestors that all exited; the path remembered for an
// executable before /proc is asked; no fact without a trace; the cut flag with the trace it
// qualifies. The naming of a single ancestor is trace_naming_test.go's.

// Four ancestors and their executables: npm and make, programs the rules file names; bash and
// a nameless one, outside it. The pids are above pid_max (gonePid): no process can have them,
// so /proc has none of them, as for ancestors that exited before the daemon handled the event.
var (
	npmExe     = rules.ExeKey{Ino: 501, Dev: 8<<20 | 1}
	bashExe    = rules.ExeKey{Ino: 502, Dev: 8<<20 | 1}
	makeExe    = rules.ExeKey{Ino: 504, Dev: 8<<20 | 1}
	npm        = traceStep{Pid: gonePid, ExeIno: 501, ExeDev: 8<<20 | 1}
	bash       = traceStep{Pid: gonePid + 1, ExeIno: 502, ExeDev: 8<<20 | 1}
	nameless   = traceStep{Pid: gonePid + 2, ExeIno: 503, ExeDev: 8<<20 | 1}
	makeStep   = traceStep{Pid: gonePid + 3, ExeIno: 504, ExeDev: 8<<20 | 1}
	sampleLine = `{"type":"event","id":0,"time":"2026-10-11T12:00:00Z","program":"curl","path":"/usr/bin/curl",` +
		`"pid":4242,"ppid":0,"comm":"curl","addr":"1.1.1.1","port":443,"protocol":"tcp","verdict":"allow-rule",` +
		`"rule":{"id":1,"note":"","source":"t"},"hook":"connect","cookie":77}`
)

// stepOf is the wire shape of a raw ancestor with the names given.
func stepOf(a traceStep, program, path string) api.TraceStep {
	return api.TraceStep{Pid: int(a.Pid), Program: program, Path: path}
}

// keyOf is the executable identity of a raw ancestor.
func keyOf(a traceStep) rules.ExeKey { return rules.ExeKey{Ino: a.ExeIno, Dev: a.ExeDev} }

// withAncestors fills the record's trace with the ancestors given, nearest first, and the cut
// flag.
func withAncestors(e *snitchbpf.SnitchEvent, cut bool, ancestors ...traceStep) *snitchbpf.SnitchEvent {
	e.TraceCut = 0
	if cut {
		e.TraceCut = 1
	}
	e.TraceLen = uint8(len(ancestors))
	for i, a := range ancestors {
		e.Trace[i] = snitchbpf.SnitchTraceSlot{Pid: a.Pid, ExeIno: a.ExeIno, ExeDev: a.ExeDev}
	}
	return e
}

// namedExe is a program the rules file maps one executable identity to.
type namedExe struct {
	name string
	exe  rules.ExeKey
}

// namingSnap is a snapshot whose rules file names each given program for /usr/bin/<name>: the
// resolver asks the test's own filesystem, which answers that each path is the program's exe.
func namingSnap(t *testing.T, named ...namedExe) *snapshot {
	t.Helper()
	src, paths := "", map[string]rules.ExeKey{}
	for _, p := range named {
		path := "/usr/bin/" + p.name
		src += "[[program]]\nname = \"" + p.name + "\"\npaths = [\"" + path + "\"]\n\n"
		paths[path] = p.exe
	}
	f, err := rules.Parse(strings.NewReader(src), "t")
	if err != nil {
		t.Fatal(err)
	}
	fs := rules.FS{Glob: func(p string) ([]string, error) { return []string{p}, nil },
		EvalSymlink: func(p string) (string, error) { return p, nil },
		Identity:    func(p string) (rules.ExeKey, error) { return paths[p], nil }}
	res, err := rules.Resolve(f, fs)
	if err != nil {
		t.Fatal(err)
	}
	return &snapshot{res: res, ent: rules.Encode(res)}
}

// traceRig is onRecord's daemon over a snapshot that maps npm's and make's executables to
// their programs, with an empty path cache.
func traceRig(t *testing.T) (*daemon, *pumpRig, *pathCache) {
	t.Helper()
	c := freshPaths(t)
	d, r := newPumpRig(t)
	d.st.publish(namingSnap(t, namedExe{"npm", npmExe}, namedExe{"make", makeExe}))
	return d, r, c
}

// wireLine is an event as the wire carries it.
func wireLine(t *testing.T, e api.Event) string {
	t.Helper()
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The Done-when's first clause: a record whose ancestors all exited is served as a named
// three-level trace, each name from its own source: the configured name of a program the
// loaded programs map by the executable's identity (two of them, each with the path remembered
// for its executable), and the path the cache remembers for an ancestor outside the rules file
// (6.2). A fourth ancestor nobody names is its pid alone. The trace informs only (6.5): the
// event's own facts are those of the event without it.
func TestOnRecordServesANamedTraceForExitedAncestors(t *testing.T) {
	d, r, c := traceRig(t)
	c.Put(npmExe, "/usr/bin/node")
	c.Put(bashExe, "/usr/bin/bash")
	c.Put(makeExe, "/usr/bin/make")
	e := unknown() // curl, outside the rules file; its own process is gone too
	noKernelPath(&e)
	withAncestors(&e, false, npm, bash, makeStep, nameless)
	d.onRecord(rawOf(e, 0))
	got := r.events[0]
	want := []api.TraceStep{stepOf(npm, "npm", "/usr/bin/node"), stepOf(bash, "", "/usr/bin/bash"),
		stepOf(makeStep, "make", "/usr/bin/make"), stepOf(nameless, "", "")}
	if !reflect.DeepEqual(got.Trace, want) || got.TraceCut {
		t.Fatalf("trace %+v, cut %v\nwant %+v", got.Trace, got.TraceCut, want)
	}
	carried(t, got, "unknown", "", "curl")
	line := wireLine(t, got)
	tail := fmt.Sprintf(`"trace":[{"pid":%d,"program":"npm","path":"/usr/bin/node"},`+
		`{"pid":%d,"path":"/usr/bin/bash"},{"pid":%d,"program":"make","path":"/usr/bin/make"},{"pid":%d}],"exe":"8:1:100"}`,
		npm.Pid, bash.Pid, makeStep.Pid, nameless.Pid)
	if !strings.HasSuffix(line, tail) {
		t.Fatalf("the trace comes last but for the executable:\n got %s\nwant it to end with %s", line, tail)
	}
	if strings.Contains(line, "traceCut") {
		t.Fatalf("an uncut trace says nothing about a cut: %s", line)
	}
}

// The order of the sources at the pump: an ancestor that still lives is named by the path
// remembered for its executable, before /proc is asked for its pid. The live process is this
// test, whose real executable is not what the cache remembers for the identity.
func TestOnRecordTraceNamesALiveAncestorByTheRememberedPath(t *testing.T) {
	d, r, c := traceRig(t)
	live := traceStep{Pid: uint32(os.Getpid()), ExeIno: 77, ExeDev: 8<<20 | 1}
	if p := exeOf(live.Pid); p == "" {
		t.Fatalf("/proc/%d/exe is not readable in the test", live.Pid)
	}
	c.Put(keyOf(live), "/remembered/konsole")
	e := unknown()
	noKernelPath(&e)
	d.onRecord(rawOf(*withAncestors(&e, false, live), 0))
	if got := r.events[0].Trace; !reflect.DeepEqual(got, []api.TraceStep{{Pid: int(live.Pid), Path: "/remembered/konsole"}}) {
		t.Fatalf("a live ancestor whose executable is remembered: %+v", got)
	}
}

// An ancestor never seen before that still lives is named by /proc, and the path read is
// remembered for its executable: the same ancestor, gone by the next event, is named by the
// cache (6.2).
func TestOnRecordTraceNamesAnUnseenLiveAncestorFromProcAndRemembersItsPath(t *testing.T) {
	d, r, c := traceRig(t)
	live := traceStep{Pid: uint32(os.Getpid()), ExeIno: 77, ExeDev: 8<<20 | 1} // this test's own process
	selfPath := exeOf(live.Pid)
	if selfPath == "" {
		t.Fatalf("/proc/%d/exe is not readable in the test", live.Pid)
	}
	e := unknown()
	noKernelPath(&e)
	d.onRecord(rawOf(*withAncestors(&e, false, live), 0))
	if got := r.events[0].Trace; !reflect.DeepEqual(got, []api.TraceStep{{Pid: int(live.Pid), Path: selfPath}}) {
		t.Fatalf("a live ancestor nobody saw is named by /proc: %+v", got)
	}
	equal(t, "the path /proc gave, remembered", c.Get(keyOf(live)), selfPath)
	gone := live // the same ancestor by the next event, its pid gone
	gone.Pid = gonePid
	d.onRecord(rawOf(*withAncestors(&e, false, gone), 0))
	if got := r.events[1].Trace; !reflect.DeepEqual(got, []api.TraceStep{{Pid: int(gonePid), Path: selfPath}}) {
		t.Fatalf("an ancestor that exited keeps the remembered path: %+v", got)
	}
}

// The Done-when's second clause: a record without a trace serves no trace fact, so its line is
// the one the daemon served before the trace existed, byte for byte. A cut flag without a trace
// is no fact (6.6): the kernel sets it only with all eight slots filled, and a flag about a
// trace that is not there says nothing a client could show.
func TestOnRecordServesNoTraceFactWithoutSlots(t *testing.T) {
	freshPaths(t)
	d, r := newPumpRig(t)
	e := sample()
	d.onRecord(rawOf(e, 0))
	e.TraceCut = 1
	d.onRecord(rawOf(e, 0))
	if line := wireLine(t, toEvent(&e, fakeSnap(t), noProc, evNow, nil)); line != sampleLine {
		t.Fatalf("the conversion without a trace changed:\n got %s\nwant %s", line, sampleLine)
	}
	for i := range r.events {
		r.events[i].Time = evNow // the pump stamps the wall clock; the golden's time is fixed
		if line := wireLine(t, r.events[i]); line != sampleLine {
			t.Fatalf("event %d:\n got %s\nwant %s", i, line, sampleLine)
		}
	}
}

// All eight slots are eight steps, and the kernel's cut flag is served with them (6.3); without
// the flag the line does not mention a cut.
func TestOnRecordTraceServesEightSlotsAndTheCutFlag(t *testing.T) {
	d, r, _ := traceRig(t)
	var chain []traceStep
	for i := range sample().Trace {
		chain = append(chain, traceStep{Pid: gonePid + uint32(i), ExeIno: uint64(600 + i), ExeDev: 8<<20 | 1})
	}
	e := unknown()
	noKernelPath(&e)
	for _, cut := range []bool{true, false} {
		d.onRecord(rawOf(*withAncestors(&e, cut, chain...), 0))
		got := r.events[len(r.events)-1]
		if len(got.Trace) != traceDepth || got.TraceCut != cut {
			t.Fatalf("cut %v: %d steps, cut %v", cut, len(got.Trace), got.TraceCut)
		}
		for i, step := range got.Trace {
			if step != stepOf(chain[i], "", "") {
				t.Fatalf("cut %v: step %d is %+v", cut, i, step)
			}
		}
		if line := wireLine(t, got); strings.HasSuffix(line, `"traceCut":true,"exe":"8:1:100"}`) != cut {
			t.Fatalf("cut %v: %s", cut, line)
		}
	}
}
