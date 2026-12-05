package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/norandom/snitch/internal/rules"
)

// tunnelguard_test.go: requirement 7.7 as a property of the daemon's source (desktop-split 5.3).
// The verdict is in the kernel's record before the daemon reads it; the class is attached to the
// API event afterwards, in one call whose result goes straight to the API. These tests pin, per
// function, every place that imports the tunnel package or names a field or selector that carries
// a class or the tunnel facts (Tunnel, TunnelVia, the API state's tunnel side, the status's
// Tunnels): a new reader anywhere, in a decision path or not, fails here and needs a change a
// review sees. internal/api pins its own readers the same way (TestOnlyTheTableBookkeepingReadsTheClass).
//
// What a source-level guard cannot catch: the class read without naming it (reflection, encoding
// an event or a row and searching the text, a subscriber of the daemon's own API), or a new name
// that carries it. TestVerdictsAndRowsIdenticalWithAndWithoutTunnelState covers those for the
// flows it sends: the same records with and without the tunnel state must give the same events,
// table rows and learned rules in every field but the class.

// watched are the selectors that carry a class or the tunnel facts.
var watched = []string{"Tunnel", "TunnelVia", "tunnel", "Tunnels"}

// uses maps each function of the daemon (tests aside) that reaches the classification, as
// file:function, to what it references; an import of the tunnel package counts as file:import.
// The non-function declarations of a file share the key file:declarations, and functions of one
// name in one file (methods of two types) share theirs: the counts of one key are added, so a
// second declaration under a pinned key changes the key's counts instead of replacing them.
func uses(t *testing.T) map[string]map[string]int {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]int{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); p == "github.com/norandom/snitch/internal/tunnel" {
				addUses(out, name+":import", map[string]int{"import": 1})
			}
		}
		for _, decl := range f.Decls {
			if seen := selectorsIn(decl); len(seen) > 0 {
				addUses(out, name+":"+declName(decl), seen)
			}
		}
	}
	return out
}

// addUses adds the counts seen to those of key k.
func addUses(out map[string]map[string]int, k string, seen map[string]int) {
	m := out[k]
	if m == nil {
		m = map[string]int{}
		out[k] = m
	}
	for s, n := range seen {
		m[s] += n
	}
}

func selectorsIn(n ast.Node) map[string]int {
	seen := map[string]int{}
	ast.Inspect(n, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok && slices.Contains(watched, s.Sel.Name) {
			seen[s.Sel.Name]++
		}
		return true
	})
	return seen
}

func declName(d ast.Decl) string {
	if fn, ok := d.(*ast.FuncDecl); ok {
		return fn.Name.Name
	}
	return "declarations"
}

func TestOnlyTheTunnelFilesReachTheClassification(t *testing.T) {
	want := map[string]map[string]int{
		"tunnelfacts.go:import":      {"import": 1},
		"tunnelscan.go:import":       {"import": 1},
		"tunnelroute.go:import":      {"import": 1},
		"tunnelfacts.go:mark":        {"Tunnel": 2, "TunnelVia": 1},
		"tunnelfacts.go:tunnelsLine": {"tunnel": 1},
		"events.go:onRecord":         {"tunnel": 1}, // the one mark call, below
		"api.go:apiJobs":             {"tunnel": 1}, // built
		"api.go:facts":               {"tunnel": 1, "Tunnels": 1},
		"jobs_split.go:tunnelJobs":   {"tunnel": 2},
		"tunnelfacts.go:status":      {"Tunnels": 1}, // the route side's interfaces, for display
		"tunnelfacts.go:unheld":      {"Tunnels": 1}, // the same, for the unheld observation
		"follow.go:record":           {"Tunnels": 1}, // the status record's line
		"ctl_status.go:lines":        {"Tunnels": 2}, // printed by snitchd status
	}
	got := uses(t)
	for _, k := range slices.Sorted(maps.Keys(got)) {
		if !maps.Equal(got[k], want[k]) {
			t.Errorf("%s references the classification as %v, want %v", k, got[k], want[k])
		}
	}
	for k := range want {
		if _, ok := got[k]; !ok {
			t.Errorf("%s no longer references the classification; update this guard with the change", k)
		}
	}
}

// The pump's one mark call takes the API event toEvent built (the verdict already in it, as the
// kernel decided) and its result is the argument of d.emit, and nothing else's.
func TestTheClassGoesOnlyToTheAPIEvent(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "events.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	marks, emitted := 0, 0
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if isCall(call, "mark") {
			marks++
		}
		if emitsMark(call) {
			emitted++
		}
		return true
	})
	if marks != 1 || emitted != 1 {
		t.Fatalf("events.go has %d mark calls and %d of them as d.emit(mark(withTrace(...), &e)); want one, so placed", marks, emitted)
	}
}

// emitsMark reports whether c is emit(mark(withTrace(...), x)).
func emitsMark(c *ast.CallExpr) bool {
	if !isCall(c, "emit") || len(c.Args) != 1 {
		return false
	}
	arg, ok := c.Args[0].(*ast.CallExpr)
	if !ok || !isCall(arg, "mark") || len(arg.Args) != 2 {
		return false
	}
	inner, ok := arg.Args[0].(*ast.CallExpr)
	return ok && isCall(inner, "withTrace")
}

func isCall(c *ast.CallExpr, name string) bool {
	s, ok := c.Fun.(*ast.SelectorExpr)
	if ok {
		return s.Sel.Name == name
	}
	id, ok := c.Fun.(*ast.Ident)
	return ok && id.Name == name
}

// A learned observation has no field a class could travel in: the learner writes rules.
func TestALearnedObservationHasNoClass(t *testing.T) {
	ty := reflect.TypeFor[rules.Observation]()
	for i := range ty.NumField() {
		if n := strings.ToLower(ty.Field(i).Name); strings.Contains(n, "tunnel") || strings.Contains(n, "class") {
			t.Fatalf("rules.Observation has %s", ty.Field(i).Name)
		}
	}
}
