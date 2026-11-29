package api

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// trace_test.go: the process trace on the wire (desktop-split 3.2, Req 6.1, 6.4, 11.8): a step's
// shape, the two optional facts at the end of an event and of a row, a row carrying the trace of
// its most recent event, and the API document's examples decoding and encoding back.

// designTrace is the chain of the design's example: a build tool's curl under npm (the program
// the rules file names for node) under bash under a terminal.
var designTrace = []TraceStep{{Pid: 4100, Program: "npm", Path: "/usr/bin/node"},
	{Pid: 3990, Path: "/usr/bin/bash"}, {Pid: 3801, Path: "/usr/bin/konsole"}}

const designTraceJSON = `[{"pid":4100,"program":"npm","path":"/usr/bin/node"},` +
	`{"pid":3990,"path":"/usr/bin/bash"},{"pid":3801,"path":"/usr/bin/konsole"}]`

// A step is its pid with the names the daemon could give it, in that order; a step nobody could
// name is the pid alone.
func TestTraceStepJSON(t *testing.T) {
	for _, c := range []struct {
		step TraceStep
		want string
	}{
		{TraceStep{Pid: 4100, Program: "npm", Path: "/usr/bin/node"}, `{"pid":4100,"program":"npm","path":"/usr/bin/node"}`},
		{TraceStep{Pid: 3990, Path: "/usr/bin/bash"}, `{"pid":3990,"path":"/usr/bin/bash"}`},
		{TraceStep{Pid: 3801}, `{"pid":3801}`},
		{TraceStep{}, `{"pid":0}`}, // the pid is written even at 0; an empty name is not written
	} {
		if got := string(Encode(c.step)); got != c.want+"\n" {
			t.Fatalf("step %+v:\n got %s\nwant %s", c.step, got, c.want)
		}
	}
}

// The two facts are optional keys of an event and of a row: written after every older key and
// only when there is a trace, so a message without one is the line it was before.
func TestTraceFactsAreOptionalKeys(t *testing.T) {
	e := Event{Type: "event", Program: "unknown", Trace: designTrace, TraceCut: true}
	wantKeys(t, keysOf(t, e), "type", "id", "time", "program", "path", "pid", "ppid", "comm",
		"addr", "port", "protocol", "verdict", "rule", "hook", "cookie", "trace", "traceCut")
	if b := string(Encode(e)); !strings.HasSuffix(b, `"cookie":0,"trace":`+designTraceJSON+`,"traceCut":true}`+"\n") {
		t.Fatalf("the facts come last on an event: %s", b)
	}
	row := Entry{Program: "unknown", Comm: "curl", Trace: designTrace}
	if b := string(Encode(row)); !strings.HasSuffix(b, `"comm":"curl","trace":`+designTraceJSON+`}`+"\n") {
		t.Fatalf("the facts come last on a row, and an uncut trace says nothing about a cut: %s", b)
	}
	for _, v := range []any{Event{}, Event{Type: "event"}, Event{Trace: []TraceStep{}}, Entry{}, Entry{Comm: "curl"},
		Entry{Trace: []TraceStep{}}} { // an empty trace is no trace
		for _, k := range keysOf(t, v) {
			if k == "trace" || k == "traceCut" {
				t.Fatalf("%T without a trace includes %s", v, k)
			}
		}
	}
}

// Req 6.4: a row carries the trace of its most recent event that has one, with its cut flag, as
// it carries that event's comm; an event without a trace does not erase the last one given. The
// summary and every window's snapshot carry it.
func TestEntryCarriesTheTraceOfItsLastEvent(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	e := ev("curl", "1.1.1.1", 443, "allow-rule")
	e.Trace = designTrace
	tb.Observe(e)
	if row := onlyRow(t, tb.Changed(time.Time{})); !reflect.DeepEqual(row.Trace, designTrace) || row.TraceCut {
		t.Fatalf("first event: trace %+v, cut %v", row.Trace, row.TraceCut)
	}
	cut := make([]TraceStep, 8)
	for i := range cut {
		cut[i] = TraceStep{Pid: 5000 - i}
	}
	e.Trace, e.TraceCut = cut, true
	tb.Observe(e)
	e.Trace, e.TraceCut = nil, false // an event without a trace does not erase the last one given
	tb.Observe(e)
	tb.Observe(ev("silent", "1.1.1.1", 443, "allow-rule")) // none of its events carries a trace
	// the summary, then a snapshot of every window: the trace travels with the row
	if row := onlyTrace(t, tb.Changed(time.Time{})); !reflect.DeepEqual(row.Trace, cut) || !row.TraceCut {
		t.Fatalf("summary: trace %+v, cut %v", row.Trace, row.TraceCut)
	}
	for _, w := range Windows {
		if row := onlyTrace(t, snapshot(t, tb, w)); !reflect.DeepEqual(row.Trace, cut) || !row.TraceCut {
			t.Fatalf("window %v: trace %+v, cut %v", w, row.Trace, row.TraceCut)
		}
	}
}

// onlyTrace is the one row of rows that carries a trace, and fails when another row carries a
// trace or a cut flag.
func onlyTrace(t *testing.T, rows []Entry) Entry {
	t.Helper()
	var found []Entry
	for _, row := range rows {
		if row.TraceCut && len(row.Trace) == 0 {
			t.Fatalf("row %+v says its trace was cut without carrying it", row)
		}
		if len(row.Trace) > 0 {
			found = append(found, row)
		}
	}
	if len(found) != 1 {
		t.Fatalf("rows carrying a trace: %+v, want exactly one", found)
	}
	return found[0]
}

// apiDocument is the API reference; the tests hold its examples to the wire.
const apiDocument = "../../examples/api.md"

// documentExamples is every example of the API document that is an event or a table row, in
// document order. The document writes an example over several lines when it is long, and a row
// inside a reply closes the reply on the same line; each example is the first complete object
// from the line that opens it. The learned reply's observations open like a row and are left out.
func documentExamples(t *testing.T) []string {
	t.Helper()
	doc, err := os.ReadFile(apiDocument)
	if err != nil {
		t.Fatalf("read %s: %v", apiDocument, err)
	}
	split := strings.Split(string(doc), "\n")
	var examples []string
	for i, line := range split {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, `{"type": "event"`) && !strings.HasPrefix(line, `{"program": "`) {
			continue
		}
		example, ok := firstObject(strings.Join(append([]string{line}, split[i+1:]...), " "))
		if !ok {
			t.Fatalf("%s: the example at line %d is not closed: %s", apiDocument, i+1, line)
		}
		if strings.HasPrefix(line, `{"type": "event"`) || strings.Contains(example, `"allowCount"`) {
			examples = append(examples, example) // an event, or a row: the learned reply's observations are not
		}
	}
	return examples
}

// firstObject is the first complete JSON object of text, which opens with text's first bracket
// and may span lines; ok is false when it never closes. Brackets inside strings do not count.
func firstObject(text string) (string, bool) {
	depth, quoted, escaped := 0, false, false
	for i, r := range text {
		switch {
		case escaped:
			escaped = false
			continue
		case quoted && r == '\\':
			escaped = true
			continue
		case r == '"':
			quoted = !quoted
			continue
		case quoted:
			continue
		}
		switch r {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
		}
		if depth == 0 {
			return text[:i+utf8.RuneLen(r)], true
		}
	}
	return "", false
}

// checkExample decodes one document example into the wire type the daemon encodes it with, and
// fails unless encoding it back gives the same bytes, spacing aside (the document writes its
// examples with spaces, the daemon without).
func checkExample(t *testing.T, example string) {
	t.Helper()
	var msg any = &Event{}
	if strings.HasPrefix(example, `{"program": "`) {
		msg = &Entry{}
	}
	if err := json.Unmarshal([]byte(example), msg); err != nil {
		t.Fatalf("example %s\ndoes not decode: %v", example, err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(example)); err != nil {
		t.Fatalf("example %s: %v", example, err)
	}
	if got := string(Encode(msg)); got != compact.String()+"\n" {
		t.Fatalf("example\n doc %s\ndecodes into a type that encodes\n got %s", compact.String(), got)
	}
}

// traceFacts says which examples of the trace's documentation an example is: an event's, one
// of those showing the cut flag, or a row's. An example without a trace is none of them.
func traceFacts(example string) (event, cut, row bool) {
	if !strings.Contains(example, `"trace"`) {
		return false, false, false
	}
	if strings.HasPrefix(example, `{"program": "`) {
		return false, false, true
	}
	return true, strings.Contains(example, `"traceCut": true`), false
}

func count(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Req 11.8: every event and row example of the API document is a line the daemon could have
// written. The trace is documented with an event's example, a row's, and the cut flag with an
// event's.
func TestAPIDocumentExamplesDecodeAndEncodeBack(t *testing.T) {
	examples := documentExamples(t)
	if len(examples) < 6 { // the two events and four rows the document had before the trace
		t.Fatalf("%d event and row examples found in %s; the extraction lost some", len(examples), apiDocument)
	}
	var shown [3]int
	for _, example := range examples {
		checkExample(t, example)
		event, cut, row := traceFacts(example)
		shown[0], shown[1], shown[2] = shown[0]+count(event), shown[1]+count(cut), shown[2]+count(row)
	}
	if shown[0] == 0 || shown[1] == 0 || shown[2] == 0 {
		t.Fatalf("the document shows the trace on %d events (%d of them cut) and %d rows; each needs an example",
			shown[0], shown[1], shown[2])
	}
}
