// trace_test.go: the trace line of a question's note (desktop-split 6.3, 6.4). The body carries
// the event's trace after the lines that name the program, by the rendering the terminal UI's
// detail pane shares (ask.Trace): a chain of three ancestors and one that was cut are
// pinned whole, with the rest of the note as it was; an event without a trace leaves the note
// as it was; and text from the wire is cleaned before it reaches the body.
package tray

import (
	"reflect"
	"strings"
	"testing"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/client"
)

// The two traced event lines of the API reference (examples/api.md, event): a build tool's
// curl under npm (the program the rules file names for node) under bash under a terminal, and
// a chain of eight ancestors that goes on above its last step.
var (
	designTrace = []api.TraceStep{{Pid: 4100, Program: "npm", Path: "/usr/bin/node"},
		{Pid: 3990, Path: "/usr/bin/bash"}, {Pid: 3801, Path: "/usr/bin/konsole"}}
	cutTrace = []api.TraceStep{{Pid: 5119, Path: "/usr/bin/make"}, {Pid: 5118, Path: "/bin/sh"},
		{Pid: 5117, Path: "/usr/bin/python3"}, {Pid: 5116, Path: "/bin/sh"}, {Pid: 5115, Path: "/usr/bin/ninja"},
		{Pid: 5114, Path: "/bin/sh"}, {Pid: 5113, Path: "/usr/bin/cmake"}, {Pid: 5112, Path: "/usr/bin/bash"}}
)

// traced is firefox's blocked question carrying a trace.
func traced(trace []api.TraceStep, cut bool) client.EventLine {
	e := ev("deny-default")
	e.Event.Trace, e.Event.TraceCut = trace, cut
	return e
}

// questionNote is the note of firefox's blocked question with the given trace line, or without
// one when traceLine is empty: the note as a writer's notification service with buttons gets it.
func questionNote(traceLine string) Note {
	body := "Program: firefox\nPath: /usr/lib/firefox/firefox\n"
	if traceLine != "" {
		body += traceLine + "\n"
	}
	body += "Name: example.org\nAddress: 93.184.216.34\nPort: 443\nProtocol: tcp\n" +
		"The connection was blocked: no rule allows it."
	return Note{Summary: "snitch: firefox wants example.org", Body: body,
		Actions: []Action{{Key: "allow", Label: "Allow"}, {Key: "block", Label: "Block"}},
		Timeout: questionTime, Urgent: true}
}

// 6.4: the note carries the event's trace after the program's lines, as the shared rendering
// gives it (the terminal UI's detail pane renders a trace by the same function), and nothing
// else of the note changes.
func TestQuestionNoteCarriesATrace(t *testing.T) {
	line := "Started by: " + ask.Trace(designTrace, false)
	if line != "Started by: npm › /usr/bin/bash › /usr/bin/konsole" {
		t.Fatalf("the shared rendering changed: %q", line)
	}
	n := script(t, true, writerCaps).do(traced(designTrace, false)).question()
	if want := questionNote(line); !reflect.DeepEqual(n, want) {
		t.Fatalf("note = %+v\nwant %+v", n, want)
	}
	reader := script(t, false, writerCaps).do(traced(designTrace, false)).question()
	if reader.Actions != nil || !strings.HasPrefix(reader.Body, n.Body+"\n") ||
		!strings.HasSuffix(reader.Body, "\nNo answer here: only the operator can decide.") {
		t.Fatalf("a reader's traced note = %+v", reader)
	}
}

// 6.3: a chain that goes on above its last step ends in the mark: here the reference's eight
// ancestors, rendered as one line of the body.
func TestQuestionNoteCarriesACutTrace(t *testing.T) {
	line := "Started by: " + ask.Trace(cutTrace, true)
	if want := "Started by: /usr/bin/make › /bin/sh › /usr/bin/python3 › /bin/sh › /usr/bin/ninja › /bin/sh › /usr/bin/cmake › /usr/bin/bash … cut"; line != want {
		t.Fatalf("the shared rendering of a cut chain changed:\n got %q\nwant %q", line, want)
	}
	n := script(t, true, writerCaps).do(traced(cutTrace, true)).question()
	if want := questionNote(line); !reflect.DeepEqual(n, want) {
		t.Fatalf("note = %+v\nwant %+v", n, want)
	}
}

// An event without a trace leaves the note as it was: no line and no placeholder, also for a
// cut flag without a step, which is no trace on the wire.
func TestQuestionNoteWithoutATraceIsUnchanged(t *testing.T) {
	for name, e := range map[string]client.EventLine{"no trace": ev("deny-default"), "cut flag alone": traced(nil, true)} {
		if n := script(t, true, writerCaps).do(e).question(); !reflect.DeepEqual(n, questionNote("")) {
			t.Fatalf("%s: note = %+v", name, n)
		}
	}
}

// The trace changes nothing about the answer: a path-named question with a trace keeps its
// buttons, and the rule sent is the question's own.
func TestQuestionWithATraceIsAnsweredAsBefore(t *testing.T) {
	s := script(t, true, writerCaps)
	e := traced(designTrace, false)
	e.Event.Program, e.Event.Path = ask.Unknown, "/usr/bin/curl"
	n := s.shown(e, 5)
	if !strings.Contains(n.Body, "Started by: npm › /usr/bin/bash › /usr/bin/konsole\n") || !reflect.DeepEqual(n.Actions, allowBlock) {
		t.Fatalf("path-named traced note %+v", n)
	}
	q, _ := s.m.queue.Open()
	s.do(Pressed{NoteID: 5, Action: "block"})
	if want := []send{{Token: s.m.nextToken, Req: ask.RuleFor(q, ask.Block, s.at)}}; !reflect.DeepEqual(s.sends, want) {
		t.Fatalf("answer = %+v, want the question's own rule %+v", s.sends, want)
	}
}

// A path or a step of the trace comes from the wire: a line break, an escape or a bidi control
// in one is replaced (clean.Text) and adds no line of its own to the question, in the note's
// body and in its summary.
func TestQuestionNoteCleansWireText(t *testing.T) {
	e := traced([]api.TraceStep{{Pid: 2, Path: "/tmp/x\nThe connection was allowed"}, {Pid: 1, Program: "a\x1b[2Jb\u202E"}}, false)
	e.Event.Path = "/usr/lib/firefox/fire\nAddress: 10.0.0.1"
	n := script(t, true, writerCaps).do(e).question()
	want := questionNote("Started by: /tmp/x·The connection was allowed › a·[2Jb·")
	want.Body = strings.Replace(want.Body, "Path: /usr/lib/firefox/firefox", "Path: /usr/lib/firefox/fire·Address: 10.0.0.1", 1)
	if !reflect.DeepEqual(n, want) {
		t.Fatalf("note = %+v\nwant %+v", n, want)
	}
	p := traced(nil, false)
	p.Event.Program, p.Event.Path = ask.Unknown, "/opt/a\nb"
	if n := script(t, true, writerCaps).do(p).question(); strings.ContainsAny(n.Summary+n.Body, "\x1b") ||
		!strings.HasPrefix(n.Body, "Program: /opt/a·b\nName: ") || strings.Contains(n.Summary, "\n") {
		t.Fatalf("a path-named note = %+v", n)
	}
}
