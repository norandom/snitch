// debtable_test.go: the readers for the package table in .dagger/deb.go and
// for that file's lines of Go code. The deb is assembled by the pipeline
// module, which this package cannot import, so the tests read that source the
// way cmd/snitch's pins read theirs. The table is parsed as the compiler
// parses it, so a row is read by what it says and not by how it is formatted,
// and the Go lines are counted with comments and the scripts' own text left
// out: a property that must hold for every package is proven by its being
// written once. A red test here stops a package from being built wrong; it
// never touches a connection.
package lsm

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"strconv"
	"strings"
	"testing"
)

// debRow is one package table row as debTable reads it.
type debRow struct {
	name, arch, payload, notes string
}

// parseDebGo parses .dagger/deb.go: the table is read as the compiler reads
// it, so formatting cannot change what a row says.
func parseDebGo(t *testing.T) (*token.FileSet, *ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, debGoRelPath, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("%s does not parse: %v", debGoRelPath, err)
	}
	return fset, file
}

// tableLiteral returns the initializer of `var debPackages = []debPackage{...}`.
func tableLiteral(t *testing.T, file *ast.File) *ast.CompositeLit {
	t.Helper()
	for _, decl := range file.Decls {
		values, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range values.Specs {
			value, ok := spec.(*ast.ValueSpec)
			if !ok || len(value.Names) != 1 || value.Names[0].Name != "debPackages" {
				continue
			}
			literal, ok := value.Values[0].(*ast.CompositeLit)
			if !ok {
				t.Fatal("debPackages is no longer a composite literal; this test reads it as Go")
			}
			return literal
		}
	}
	t.Fatal("deb.go no longer declares `var debPackages = []debPackage{...}`: one function builds every package from one table")
	return nil
}

// stringValue reads a table field: a quoted string, or the name of a constant.
func stringValue(t *testing.T, expr ast.Expr) string {
	t.Helper()
	switch value := expr.(type) {
	case *ast.BasicLit:
		text, err := strconv.Unquote(value.Value)
		if err != nil {
			t.Fatalf("a package table field is not a quoted string: %s", value.Value)
		}
		return text
	case *ast.Ident:
		return value.Name
	}
	t.Fatalf("a package table field is neither a string nor a constant name: %s", types.ExprString(expr))
	return ""
}

// debRowOf reads one table row: its four fields, by field name.
func debRowOf(t *testing.T, row ast.Expr) debRow {
	t.Helper()
	fields, ok := row.(*ast.CompositeLit)
	if !ok {
		t.Fatalf("a package table row is no longer a literal: %s", types.ExprString(row))
	}
	var parsed debRow
	slots := map[string]*string{"name": &parsed.name, "arch": &parsed.arch, "payload": &parsed.payload, "notes": &parsed.notes}
	for _, field := range fields.Elts {
		pair, isPair := field.(*ast.KeyValueExpr)
		if !isPair {
			t.Fatalf("a package table row holds a field without a name: %s", types.ExprString(field))
		}
		key, isName := pair.Key.(*ast.Ident)
		slot, known := slots[key.Name]
		if !isName || !known {
			t.Fatalf("a package table row holds a field this test does not know: %s", types.ExprString(field))
		}
		*slot = stringValue(t, pair.Value)
	}
	if parsed.name == "" || parsed.arch == "" || parsed.payload == "" || parsed.notes == "" {
		t.Fatalf("a package table row leaves a field unset: %+v", parsed)
	}
	return parsed
}

// debTable reads the package table: one row per element, in build order.
func debTable(t *testing.T) []debRow {
	t.Helper()
	_, file := parseDebGo(t)
	literal := tableLiteral(t, file)
	var table []debRow
	for _, row := range literal.Elts {
		table = append(table, debRowOf(t, row))
	}
	if len(table) == 0 {
		t.Fatal("the package table is empty: the scan read nothing")
	}
	return table
}

// debRowNamed returns the table's row of the package, by name.
func debRowNamed(t *testing.T, name string) debRow {
	t.Helper()
	for _, row := range debTable(t) {
		if row.name == name {
			return row
		}
	}
	t.Fatalf("the package table has no row for %s", name)
	return debRow{}
}

// goCodeLines returns the lines of deb.go that are Go code: neither comments
// nor the text of a raw string constant (the scripts). A property that must
// hold for every package is counted here, where it is written once.
func goCodeLines(t *testing.T) []string {
	t.Helper()
	fset, file := parseDebGo(t)
	text := strings.Split(repoText(t, debGoRelPath), "\n")
	prose := make([]bool, len(text)+1)
	for _, group := range file.Comments {
		for _, comment := range group.List {
			markLines(prose, fset, comment.Pos(), comment.End())
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		if literal, ok := node.(*ast.BasicLit); ok && isRawString(literal) {
			markLines(prose, fset, literal.Pos(), literal.End())
		}
		return true
	})
	var code []string
	for n, line := range text {
		if !prose[n+1] {
			code = append(code, line)
		}
	}
	return code
}

// isRawString applies to a Go literal: a backquoted string, a script's text.
func isRawString(literal *ast.BasicLit) bool {
	return literal.Kind == token.STRING && strings.HasPrefix(literal.Value, "`")
}

// markLines marks the lines from first to last, endpoints included.
func markLines(marked []bool, fset *token.FileSet, first, last token.Pos) {
	for n := fset.Position(first).Line; n <= fset.Position(last).Line; n++ {
		marked[n] = true
	}
}

// codeHas counts how often text occurs in the Go code lines of deb.go:
// twice on one line is two.
func codeHas(t *testing.T, text string) int {
	t.Helper()
	count := 0
	for _, line := range goCodeLines(t) {
		count += strings.Count(line, text)
	}
	return count
}

// codeLineIs reports whether one line of Go code is exactly text, spaces
// aside: for an expression that must be the whole of what a line does.
func codeLineIs(t *testing.T, text string) bool {
	t.Helper()
	want := strings.ReplaceAll(text, " ", "")
	for _, line := range goCodeLines(t) {
		if got := strings.ReplaceAll(strings.TrimSpace(line), " ", ""); got == want {
			return true
		}
	}
	return false
}
