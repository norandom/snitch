// notes_label_test.go: a question's note names its program the way the terminal UI does, by the
// one naming rule of internal/ask (desktop-split 5.2, 5.3): a configured program by its name, a
// program outside the rules file by its path, an event with neither as unidentified with its
// process name. The daemon's wire name "unknown" is never shown.
package tray

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/client"
)

// prog is the blocked firefox question with the program's three wire fields replaced.
func prog(program, path, comm string) client.EventLine {
	e := ev("deny-default")
	e.Event.Program, e.Event.Path, e.Event.Comm = program, path, comm
	return e
}

// assertNote checks a note's summary and the lines its body starts with.
func assertNote(t *testing.T, n Note, summary string, head ...string) {
	t.Helper()
	lines := strings.Split(n.Body, "\n")
	if n.Summary != summary || len(lines) < len(head) || !slices.Equal(lines[:len(head)], head) {
		t.Fatalf("note = %q / %q, want summary %q and the body starting with %v", n.Summary, n.Body, summary, head)
	}
}

// 5.2: a configured program is named by its name, never by its path or its process name. An
// event without a path (the kernel reports the path only for a program outside the rules file)
// has no path line; one with a path keeps it after the name, as the terminal UI's detail pane
// shows a named program's executable beside its name.
func TestQuestionNoteNamesAConfiguredProgram(t *testing.T) {
	n := script(t, true, writerCaps).do(prog("firefox", "", "firefox")).question()
	assertNote(t, n, "snitch: firefox wants example.org", "Program: firefox", "Name: example.org")
	if strings.Contains(n.Body, "Path:") || strings.Contains(n.Body, "Process:") {
		t.Fatalf("a configured program without a path shows one: %+v", n)
	}
	n = script(t, true, writerCaps).do(prog("firefox", "/usr/lib/firefox/firefox", "firefox")).question()
	assertNote(t, n, "snitch: firefox wants example.org", "Program: firefox", "Path: /usr/lib/firefox/firefox")
	if strings.Contains(n.Body, "Process:") {
		t.Fatalf("a configured program shows a process line: %+v", n)
	}
}

// 5.2: a program outside the rules file is named by its path, in the body and in the summary,
// and the path is printed once: there is no second path line, and the wire name is never
// shown. The path names a rule, so the operator's note keeps its buttons and its answer is
// the rule for the path.
func TestQuestionNoteNamesAProgramByPath(t *testing.T) {
	s := script(t, true, writerCaps)
	n := s.shown(prog(ask.Unknown, "/usr/bin/curl", "curl"), 5)
	assertNote(t, n, "snitch: /usr/bin/curl wants example.org", "Program: /usr/bin/curl", "Name: example.org")
	if strings.Count(n.Body, "/usr/bin/curl") != 1 || strings.Contains(n.Body, ask.Unknown) ||
		!reflect.DeepEqual(n.Actions, allowBlock) {
		t.Fatalf("path-named note %+v", n)
	}
	q, _ := s.m.queue.Open()
	tok := s.m.nextToken + 1
	s.do(Pressed{NoteID: 5, Action: "block"})
	if want := []send{{Token: tok, Req: ask.RuleFor(q, ask.Block, s.at)}}; !reflect.DeepEqual(s.sends, want) {
		t.Fatalf("answer = %+v, want the rule for the path %+v", s.sends, want)
	}
}

// 5.3: an event with neither a name nor a path is unidentified, with its process name on its
// own line and in the summary. It stays unanswerable: no buttons, and a press writes nothing.
func TestQuestionNoteUnidentifiedWithProcessName(t *testing.T) {
	s := script(t, true, writerCaps)
	n := s.shown(prog(ask.Unknown, "", "curl"), 5)
	assertNote(t, n, "snitch: unidentified (curl) wants example.org", "Program: unidentified", "Process: curl", "Name: example.org")
	if n.Actions != nil || !strings.Contains(n.Body, "No answer: the program cannot be identified.") ||
		strings.Contains(n.Body, "Path:") || strings.Contains(n.Body, ask.Unknown) {
		t.Fatalf("unidentified note %+v", n)
	}
	if s.do(Pressed{NoteID: 5, Action: "allow"}); len(s.sends) != 0 || s.m.openNote != 5 {
		t.Fatalf("an unidentified question was answered: %+v", s.sends)
	}
}

// 5.3: without a process name the unidentified note has no process line, and its summary is
// the label alone.
func TestQuestionNoteUnidentifiedWithoutProcessName(t *testing.T) {
	n := script(t, true, writerCaps).do(prog(ask.Unknown, "", "")).question()
	assertNote(t, n, "snitch: unidentified wants example.org", "Program: unidentified", "Name: example.org")
	if strings.Contains(n.Body, "Process:") || strings.Contains(n.Body, "Path:") || strings.Contains(n.Body, ask.Unknown) {
		t.Fatalf("unidentified note %+v", n)
	}
}

// 6.9, 8.6: a path-named program is asked the same way of a reader and of a writer whose
// service shows no buttons: both notes name it by the path and carry no buttons, and only the
// reader's says why.
func TestQuestionNotePathNamedForReaderAndWithoutButtons(t *testing.T) {
	e := prog(ask.Unknown, "/usr/bin/curl", "curl")
	buttoned := script(t, true, writerCaps).do(e).question()
	reader := script(t, false, writerCaps).do(e).question()
	assertNote(t, reader, "snitch: /usr/bin/curl wants example.org", "Program: /usr/bin/curl")
	if reader.Actions != nil || !strings.Contains(reader.Body, "No answer here: only the operator can decide.") {
		t.Fatalf("reader's note %+v", reader)
	}
	plain := script(t, true, Capabilities{Available: true}).do(e).question()
	if plain.Actions != nil || plain.Body != buttoned.Body || !reflect.DeepEqual(buttoned.Actions, allowBlock) {
		t.Fatalf("notes without buttons %+v / %+v, with buttons %+v", plain, reader, buttoned)
	}
}
