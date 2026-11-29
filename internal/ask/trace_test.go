package ask

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/norandom/snitch/internal/api"
)

// trace_test.go: the one rendering of the process trace (desktop-split 6.3, 6.4). The API
// reference's own event lines are what a rendered trace is compared with, step by step, for a
// chain of three ancestors and for one the kernel cut; then the naming of a step, the order, a
// trace without a step, and the plain string a caller cleans for its own surface.

// apiDocument is the API reference; its event examples stand for the daemon's event lines.
const apiDocument = "../../examples/api.md"

// tracedEvent is one event example that carries a trace: decoded as the wire type, and as
// plain JSON, so that the rendering it stands for is read from the document alone.
type tracedEvent struct {
	event api.Event
	raw   map[string]any
	line  int
}

// tracedEvents is every event example of the reference that carries a trace. The document
// writes a long example over several lines; a decoder reads one value wherever it opens.
func tracedEvents(t *testing.T) []tracedEvent {
	t.Helper()
	doc, err := os.ReadFile(apiDocument)
	if err != nil {
		t.Fatalf("read %s: %v", apiDocument, err)
	}
	text, rest := string(doc), string(doc)
	const opens = `{"type": "event"`
	var out []tracedEvent
	for {
		i := strings.Index(rest, opens)
		if i < 0 {
			return out
		}
		rest = rest[i:]
		var raw map[string]any
		decode(t, rest, &raw)
		if _, traced := raw["trace"]; traced {
			var ev api.Event
			decode(t, rest, &ev)
			out = append(out, tracedEvent{event: ev, raw: raw,
				line: strings.Count(text[:len(text)-len(rest)], "\n") + 1})
		}
		rest = rest[len(opens):]
	}
}

// decode reads the first JSON value of text, which opens at its first byte.
func decode(t *testing.T, text string, v any) {
	t.Helper()
	if err := json.NewDecoder(strings.NewReader(text)).Decode(v); err != nil {
		t.Fatalf("%s: an event example does not decode: %v", apiDocument, err)
	}
}

// rendered is the rendering the document's line stands for, said without the wire type and
// without the code under test: a step by its program, else its path, else its pid; the steps in
// the line's order, nearest first; the mark of a cut chain when the line says traceCut.
func rendered(t *testing.T, raw map[string]any) string {
	t.Helper()
	steps, _ := raw["trace"].([]any)
	names := make([]string, 0, len(steps))
	for _, s := range steps {
		m, _ := s.(map[string]any)
		prog, _ := m["program"].(string)
		path, _ := m["path"].(string)
		pid, _ := m["pid"].(float64)
		switch {
		case prog != "":
			names = append(names, prog)
		case path != "":
			names = append(names, path)
		default:
			names = append(names, "pid "+strconv.Itoa(int(pid)))
		}
	}
	cut, _ := raw["traceCut"].(bool)
	if cut {
		return strings.Join(names, " › ") + " … cut"
	}
	return strings.Join(names, " › ")
}

// Req 6.4: the trace a client renders is the trace the daemon's event line carries, step for
// step. The reference shows it on a chain of three ancestors and on one of eight that goes on
// above its last step; both are read from the document.
func TestTraceIsTheTraceOfTheAPIEventLine(t *testing.T) {
	events := tracedEvents(t)
	var whole, cut bool
	for _, te := range events {
		want := rendered(t, te.raw)
		if got := Trace(te.event.Trace, te.event.TraceCut); got != want {
			t.Errorf("%s line %d:\n got %q\nwant %q", apiDocument, te.line, got, want)
		}
		if _, ok := te.raw["traceCut"]; ok {
			cut = true
		} else {
			whole = true
		}
	}
	if !whole || !cut {
		t.Fatalf("%d traced event examples in %s (whole %v, cut %v); one of each kind is needed", len(events), apiDocument, whole, cut)
	}
}

// A step is named by the one naming rule (Label): its configured name over its path, its path
// when the rules file does not name the executable, and the daemon's wire word "unknown"
// never. A step nobody could name is its pid; nothing is invented for it.
func TestTraceNamesAStepByNamePathOrPid(t *testing.T) {
	for _, c := range []struct {
		step api.TraceStep
		want string
	}{
		{api.TraceStep{Pid: 4100, Program: "npm", Path: "/usr/bin/node"}, "npm"},
		{api.TraceStep{Pid: 3990, Path: "/usr/bin/bash"}, "/usr/bin/bash"},
		{api.TraceStep{Pid: 4100, Program: Unknown, Path: "/usr/bin/node"}, "/usr/bin/node"},
		{api.TraceStep{Pid: 3801}, "pid 3801"},
		{api.TraceStep{Pid: 7, Program: Unidentified}, "unidentified"}, // a configured name is a name, whatever it spells
	} {
		if got := Trace([]api.TraceStep{c.step}, false); got != c.want {
			t.Errorf("step %+v renders %q, want %q", c.step, got, c.want)
		}
	}
}

// Req 6.3: a chain that was cut says so, after its last step; a chain that ended by itself
// says nothing about a cut.
func TestTraceSaysWhenItWasCut(t *testing.T) {
	steps := []api.TraceStep{{Pid: 5119, Path: "/usr/bin/make"}, {Pid: 5118, Path: "/bin/sh"}}
	if got, want := Trace(steps, false), "/usr/bin/make › /bin/sh"; got != want {
		t.Errorf("an uncut trace = %q, want %q", got, want)
	}
	if got, want := Trace(steps, true), "/usr/bin/make › /bin/sh … cut"; got != want {
		t.Errorf("a cut trace = %q, want %q", got, want)
	}
}

// The order is the wire's, nearest first: the first step is the parent of the connecting
// process, whatever their names and lengths.
func TestTraceKeepsTheWireOrder(t *testing.T) {
	steps := []api.TraceStep{{Pid: 9, Path: "/usr/bin/averylongname"}, {Pid: 8, Program: "b"}, {Pid: 7}, {Pid: 6, Program: "a"}}
	if got, want := Trace(steps, false), "/usr/bin/averylongname › b › pid 7 › a"; got != want {
		t.Fatalf("trace = %q, want the wire's order %q", got, want)
	}
}

// Trace is the steps' names joined by TraceSep and closed by TraceCutMark: a surface that
// shortens a line rebuilds it from StepName and the two marks and shows the same trace.
func TestTraceIsItsStepNamesJoined(t *testing.T) {
	for _, te := range tracedEvents(t) {
		names := make([]string, len(te.event.Trace))
		for i, s := range te.event.Trace {
			names[i] = StepName(s)
		}
		want := strings.Join(names, TraceSep) + map[bool]string{true: TraceCutMark}[te.event.TraceCut]
		if got := Trace(te.event.Trace, te.event.TraceCut); got != want {
			t.Fatalf("%s line %d: Trace = %q, its steps joined = %q", apiDocument, te.line, got, want)
		}
	}
}

// An empty trace is no trace (6.6): nothing is rendered, not a placeholder and not the mark,
// whatever the cut flag says.
func TestTraceOfNoStepIsNothing(t *testing.T) {
	for _, cut := range []bool{false, true} {
		for _, steps := range [][]api.TraceStep{nil, {}} {
			if got := Trace(steps, cut); got != "" {
				t.Errorf("Trace(%v, %v) = %q, want nothing", steps, cut, got)
			}
		}
	}
}

// The rendering is a plain string: ask sanitises nothing, because it reads no terminal and no
// menu (label.go); the surface that shows it cleans the trace, as the terminal UI's detail pane
// and the tray's question note do.
func TestTraceIsPlainForTheCallerToClean(t *testing.T) {
	steps := []api.TraceStep{{Pid: 1, Program: "a\x1b[31mb"}, {Pid: 2, Path: "/x\ny"}, {Pid: 3, Program: "\u202Ewolf"}}
	if got, want := Trace(steps, false), "a\x1b[31mb › /x\ny › \u202Ewolf"; got != want {
		t.Fatalf("trace = %q, want the plain string %q", got, want)
	}
}
