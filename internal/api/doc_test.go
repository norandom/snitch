package api

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// Readers can ignore optional fields, but front ends need to know their names.
func TestWireReference(t *testing.T) {
	b, err := os.ReadFile("../../examples/api.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	_, requests, _ := strings.Cut(doc, "## Requests\n")
	requests, _, _ = strings.Cut(requests, "## Unsolicited lines")
	documented := map[string]bool{}
	for line := range strings.SplitSeq(requests, "\n") {
		if names, ok := strings.CutPrefix(line, "### "); ok {
			for name := range strings.SplitSeq(names, ", ") {
				documented[name] = true
			}
		}
	}
	for name := range verbs {
		if !documented[name] {
			t.Errorf("missing request heading for %s", name)
		}
		delete(documented, name)
	}
	for name := range documented {
		t.Errorf("unknown request heading %q", name)
	}
	for _, wire := range []any{Request{}, Reply{}, Event{}, Entry{}, State{}, Status{}, Summary{}, HookStatus{}, CountersStatus{}, ProgramCounters{}, IdentityStatus{}} {
		checkOptionalFields(t, doc, reflect.TypeOf(wire))
	}
}

func checkOptionalFields(t *testing.T, doc string, typ reflect.Type) {
	t.Helper()
	for i := range typ.NumField() {
		field := typ.Field(i)
		name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
		if !strings.Contains(options, "omitempty") {
			continue
		}
		mentioned := regexp.MustCompile("\\b" + regexp.QuoteMeta(name) + "\\b")
		if !mentioned.MatchString(doc) {
			t.Errorf("document %s.%s (%s) in examples/api.md", typ, field.Name, name)
		}
	}
}
