package api

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// tunnel_test.go: the tunnel class on the wire (desktop-split 5.3, Req 7.1, 7.3, 7.7): two
// optional keys closing an event and a row, the row's class rule, the status section, and that
// nothing in this package but the table's bookkeeping reads a class.

// The class and its interface are optional keys after every older key, an event's and a row's:
// a message of an ordinary flow is the line it was before.
func TestTunnelFactsAreOptionalKeysAtTheEnd(t *testing.T) {
	e := Event{Type: "event", Program: "curl", Trace: designTrace, TraceCut: true, Tunnel: TunnelInner, TunnelVia: "tailscale0"}
	if b := string(Encode(e)); !strings.HasSuffix(b, `"traceCut":true,"tunnel":"inner","tunnelVia":"tailscale0"}`+"\n") {
		t.Fatalf("the class closes an event: %s", b)
	}
	row := Entry{Program: "tailscaled", Comm: "tailscaled", Tunnel: TunnelTransport}
	if b := string(Encode(row)); !strings.HasSuffix(b, `"comm":"tailscaled","tunnel":"transport"}`+"\n") {
		t.Fatalf("the class closes a row, and transport sends no interface: %s", b)
	}
	for _, v := range []any{Event{}, Event{Type: "event", Trace: designTrace}, Entry{}, Entry{Comm: "curl"}} {
		for _, k := range keysOf(t, v) {
			if k == "tunnel" || k == "tunnelVia" {
				t.Fatalf("%T of an ordinary flow includes %s", v, k)
			}
		}
	}
	equal(t, "transport", TunnelTransport, "transport")
	equal(t, "inner", TunnelInner, "inner")
}

func equal[T comparable](t *testing.T, what string, got, want T) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: got %v, want %v", what, got, want)
	}
}

// A row has the class of its most recent event, an ordinary one included (an exit node switched
// off), and every window serves it; a class change is a fresh event inside the dedupe window, so a
// subscriber hears of it at once, while the same class again is a duplicate.
func TestRowHasTheClassOfItsLastEvent(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	inner := cookieEv(ev("curl", "1.1.1.1", 443, "allow-monitor"), 9)
	inner.Tunnel, inner.TunnelVia = TunnelInner, "tailscale0"
	if !tb.Observe(inner) {
		t.Fatal("a new row is fresh")
	}
	tb.AddBytes(9, 100, c.now())
	classOf(t, tb, TunnelInner, "tailscale0", 100)
	c.advance(time.Second)
	if tb.Observe(inner) {
		t.Fatal("the same class inside the dedupe window is a duplicate")
	}
	ordinary := cookieEv(ev("curl", "1.1.1.1", 443, "allow-monitor"), 9)
	if !tb.Observe(ordinary) {
		t.Fatal("a class change is fresh inside the dedupe window")
	}
	classOf(t, tb, "", "", 100) // the row's bytes, earlier ones too, go with its class
	viaOther := inner
	viaOther.TunnelVia = "wg0"
	if tb.Observe(inner); !tb.Observe(viaOther) {
		t.Fatal("another interface is a class change")
	}
	classOf(t, tb, TunnelInner, "wg0", 100)
}

// classOf fails unless the table's one row, in the summary and in every window, has the class,
// the interface and the bytes.
func classOf(t *testing.T, tb *Table, class, via string, bytes uint64) {
	t.Helper()
	rows := [][]Entry{tb.Changed(time.Time{})}
	for _, w := range Windows {
		rows = append(rows, snapshot(t, tb, w))
	}
	for _, r := range rows {
		row := onlyRow(t, r)
		if row.Tunnel != class || row.TunnelVia != via || row.BytesSent != bytes {
			t.Fatalf("row %+v, want class %q via %q with %d bytes", row, class, via, bytes)
		}
	}
}

// A row no event made (bytes booked by an owner lookup) carries no class.
func TestOriginRowsCarryNoClass(t *testing.T) {
	tb := newTable(newClock())
	tb.AddBytes(5, 10, t0)
	if !tb.BindOwner(5, "tailscaled", "/usr/sbin/tailscaled", "", OriginEarlier, t0) {
		t.Fatal("the parked cookie binds")
	}
	if row := onlyRow(t, tb.Changed(time.Time{})); row.Tunnel != "" || row.TunnelVia != "" || row.Origin != OriginEarlier {
		t.Fatalf("an origin row: %+v", row)
	}
}

// The status section is optional and last; its lists are present when empty, so a client reads
// "none" rather than "not reported".
func TestStatusTunnelsSection(t *testing.T) {
	wantKeys(t, keysOf(t, Status{Hook: &HookStatus{}}), "running", "pid", "version", "mode", "source", "trial", "kept",
		"kill", "learning", "rules", "rulesError", "clients", "dropped", "entries", "evictions",
		"started", "counting", "hook")
	s := Status{Hook: &HookStatus{}, Tunnels: &TunnelStatus{Carriers: []string{}, Held: []string{}, Interfaces: []string{}, Holders: "capabilities present"}}
	if b := string(Encode(s)); !strings.HasSuffix(b, `,"tunnels":{"carriers":[],"held":[],"interfaces":[],"holders":"capabilities present","scanned":""}}`+"\n") {
		t.Fatalf("the section closes the status: %s", b)
	}
	wantKeys(t, keysOf(t, TunnelStatus{WireGuard: []string{"wg0"}, Note: "n", Partial: true, OverBudget: 1, Slow: 1, Problems: []string{"p"}}),
		"carriers", "held", "interfaces", "wireguard", "note", "holders", "scanned", "partial", "overBudget", "slow", "problems")
}

// Req 7.7 as a property of this package's source. A function reads the class when it names a class
// field (Tunnel, TunnelVia, tunnel, tunnelVia, Tunnels) or calls, by name, a function of this package
// that reads it, to a fixed point; the readers are pinned. So a new function that reads the class
// directly or through differs, view or Changed (a Carried(e) built on differs, a rule check calling
// it) fails here. What this source-level check cannot see: a call through a function value or an
// interface, reflection, encoding a message and searching its text, or a client of the API; the
// daemon's pump test compares behaviour with and without the class for those.
func TestOnlyTheTableBookkeepingReadsTheClass(t *testing.T) {
	want := []string{ // the table's bookkeeping and the paths that serve its rows, nothing that decides
		"server.go:Emit", "server.go:tick", // Observe an event; send the changed rows
		"table.go:Changed", "table.go:Observe", "table.go:differs", "table.go:view",
		"window.go:refreshCaches", "window.go:windowed", // the snapshot caches
	}
	if got := classReaders(t); !slices.Equal(got, want) {
		t.Fatalf("functions that read a tunnel class, directly or through a call: %v, want %v", got, want)
	}
}

// classReaders is every function of the package (tests aside) that reads the class, as file:name.
func classReaders(t *testing.T) []string {
	t.Helper()
	fns := packageFuncs(t)
	readers := map[string]bool{} // by function name: calls are matched by name, an over-approximation
	for changed := true; changed; {
		changed = false
		for _, f := range fns {
			added := !readers[f.Name.Name] && readsClass(f, readers)
			readers[f.Name.Name], changed = readers[f.Name.Name] || added, changed || added
		}
	}
	var out []string
	for where, f := range fns {
		if readers[f.Name.Name] {
			out = append(out, where)
		}
	}
	slices.Sort(out)
	return out
}

// packageFuncs is every function declaration of the package's non-test files, by file:name. Two
// declarations of one key (methods of two types with one name, in one file) fail the test: the map
// would keep one of them, and the other could read the class unseen.
func packageFuncs(t *testing.T) map[string]*ast.FuncDecl {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*ast.FuncDecl{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := addFuncs(out, name, f); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// addFuncs adds the function declarations of the file name to out by file:name; a key that is
// already there is an error.
func addFuncs(out map[string]*ast.FuncDecl, name string, f *ast.File) error {
	for _, d := range f.Decls {
		decl, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		key := name + ":" + decl.Name.Name
		if _, dup := out[key]; dup {
			return fmt.Errorf("%s declares two functions of one name (methods of two types?): rename one, so this guard sees both", key)
		}
		out[key] = decl
	}
	return nil
}

// Two methods of one name in one file are refused, whichever of them reads the class.
func TestTwoFunctionsOfOneKeyAreRefused(t *testing.T) {
	for _, src := range []string{
		"package api\nfunc (a) peek(e Event) bool { return e.Tunnel != \"\" }\nfunc (b) peek(Event) bool { return false }\n",
		"package api\nfunc (a) peek(Event) bool { return false }\nfunc (b) peek(e Event) bool { return e.Tunnel != \"\" }\n",
	} {
		f, err := parser.ParseFile(token.NewFileSet(), "plant.go", src, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := addFuncs(map[string]*ast.FuncDecl{}, "plant.go", f); err == nil || !strings.Contains(err.Error(), "plant.go:peek") {
			t.Errorf("two methods peek: %v, want the key refused", err)
		}
	}
}

// readsClass reports whether fn's body names a class field or calls a known reader.
func readsClass(fn *ast.FuncDecl, readers map[string]bool) bool {
	found := false
	ast.Inspect(fn, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			found = found || slices.Contains([]string{"Tunnel", "TunnelVia", "tunnel", "tunnelVia", "Tunnels"}, n.Sel.Name)
		case *ast.CallExpr:
			found = found || readers[calledName(n)]
		}
		return !found
	})
	return found
}

func calledName(c *ast.CallExpr) string {
	switch f := c.Fun.(type) {
	case *ast.SelectorExpr:
		return f.Sel.Name
	case *ast.Ident:
		return f.Name
	}
	return ""
}
