package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/norandom/snitch/internal/rules"
)

// identity-subvolume: `snitchd status` prints the identity warning as `identity:` lines after
// the tunnels and before version, nothing when the record has none; the status writer takes the
// lines from its delegate, tab-separated.
func TestStatusPrintsTheIdentityLines(t *testing.T) {
	f := newFake(nil)
	f.rec = fullRecord
	f.rec.Tunnels = "carriers none; held none; interfaces none; holders capabilities present; scanned none"
	f.rec.Identity = "warning: curl: on btrfs at /, /home: another file can carry this program's identity (w)\twarning: advice"
	code, out, errw := f.run(t, "status")
	if code != 0 || errw != "" {
		t.Fatalf("exit %d err %q", code, errw)
	}
	lines := strings.Split(out, "\n")
	got := slices.DeleteFunc(slices.Clone(lines), func(l string) bool { return !strings.HasPrefix(l, "identity:") })
	want := []string{"identity:  warning: curl: on btrfs at /, /home: another file can carry this program's identity (w)", "identity:  warning: advice"}
	if !slices.Equal(got, want) {
		t.Fatalf("identity lines\n%q\nwant\n%q", got, want)
	}
	tunnels, first, version := slices.Index(lines, line(out, "tunnels:")), slices.Index(lines, want[0]), slices.Index(lines, line(out, "version:"))
	if tunnels < 0 || !(tunnels < first && first+1 < version) {
		t.Fatalf("identity lines go between tunnels and version:\n%s", out)
	}
	f.rec.Identity = ""
	if _, out, _ = f.run(t, "status"); line(out, "identity:") != "" {
		t.Fatalf("no warning, no line:\n%s", out)
	}
	if _, _, errw = f.run(t, "status", "-h"); !strings.Contains(errw, "identity:") {
		t.Fatalf("usage does not name the key: %s", errw)
	}
}

func TestStatusWriterCarriesTheIdentityLines(t *testing.T) {
	x := newStatusFixture()
	if got := x.w.record(); got.Identity != "" {
		t.Fatalf("no delegate, no fact: %q", got.Identity)
	}
	x.w.identity = func() []string { return []string{"warning: a", "warning: b"} }
	if got := x.w.record(); got.Identity != "warning: a\twarning: b" {
		t.Fatalf("record identity %q", got.Identity)
	}
}

// TestOnlyTheReportersReadTheIdentityWarning pins, per function of the daemon (tests aside),
// every place that names the warning's lines (the state's identity, the status's and the
// record's Identity, the writer's identity delegate): a new reader, in a decision path or not,
// fails here and needs a change a review sees.
func TestOnlyTheReportersReadTheIdentityWarning(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, identityReaders(name, f)...)
	}
	// apiwrite_rules.go:claimedBy and tunnelscan.go:scanIdentities name the resolver's identity
	// function (rules.FS.Identity, rules.ScanIdentity), not the warning; they are pinned so a
	// change to them is seen too.
	want := []string{"api.go:facts", "apiwrite_rules.go:claimedBy", "ctl_status.go:lines", "follow.go:modeJobs",
		"follow.go:record", "reload.go:reload", "state.go:announce", "tunnelscan.go:scanIdentities"}
	if slices.Sort(got); !slices.Equal(got, want) {
		t.Fatalf("functions naming the identity warning %q, want %q", got, want)
	}
}

func identityReaders(name string, f *ast.File) []string {
	var out []string
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		found := false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			found = found || namesIdentity(n)
			return true
		})
		if found {
			out = append(out, name+":"+fn.Name.Name)
		}
	}
	return out
}

// namesIdentity: a selector .identity or .Identity, or a composite literal's identity: key.
func namesIdentity(n ast.Node) bool {
	if sel, ok := n.(*ast.SelectorExpr); ok {
		return sel.Sel.Name == "identity" || sel.Sel.Name == "Identity"
	}
	if kv, ok := n.(*ast.KeyValueExpr); ok {
		id, ok := kv.Key.(*ast.Ident)
		return ok && id.Name == "identity"
	}
	return false
}

func TestFactsCarryTheIdentityWarning(t *testing.T) {
	var logs []string
	d := newAPIDaemon(t, sourceFlag, &logs)
	if got := d.facts(); got.Identity != nil {
		t.Fatalf("no warning, no section: %+v", got.Identity)
	}
	d.st.publish(emptySnap())
	d.st.identity.detect = func(*rules.Resolved) []string { return []string{"warning: a", "warning: b"} }
	d.st.identity.update(d.st.current().res, d.st.current, func(string) {})
	if got := d.facts(); got.Identity == nil || !slices.Equal(got.Identity.Lines, []string{"warning: a", "warning: b"}) {
		t.Fatalf("facts identity %+v", got.Identity)
	}
}
