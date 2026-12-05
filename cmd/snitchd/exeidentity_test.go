package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	snitchbpf "github.com/norandom/snitch/internal/bpf"
	"github.com/norandom/snitch/internal/rules"
)

// exeidentity_test.go: the executable's identity as the kernel reported it reaches the API's row
// key for a program outside the rules file (api.Event.Exe), from an event and from an owner
// record; a configured program's rows stay joined by its name.

// The token is the kernel's device split as major:minor (major << 20 | minor) and the inode;
// the zero identity of a task without an executable is none.
func TestExeTokenIsTheKernelsIdentity(t *testing.T) {
	for k, want := range map[rules.ExeKey]string{
		{Ino: 100, Dev: 8<<20 | 1}:                   "8:1:100",
		{Ino: 1<<64 - 1, Dev: 259<<20 | (1<<20 - 1)}: "259:1048575:18446744073709551615",
		{Ino: 5, Dev: 0}:                             "0:0:5",
		{}:                                           "",
	} {
		equal(t, "the token of an identity", exeToken(k), want)
	}
}

// An event of a program outside the rules file carries the kernel's identity, also when its path
// came from /proc; a configured program's event and an event without an executable carry none.
func TestEventCarriesTheExecutableOfAProgramOutsideTheRulesFile(t *testing.T) {
	freshPaths(t)
	d, r := newPumpRig(t)
	d.onRecord(rawOf(unknown(), 0))
	equal(t, "the unknown program's executable", r.events[0].Exe, "8:1:100")
	live := unknown() // the kernel wrote no path: /proc gives this test's own executable
	live.Path, live.Pid, live.ExeIno = [256]int8{}, uint32(os.Getpid()), 4242
	d.onRecord(rawOf(live, 0))
	if r.events[1].Path == "" || r.events[1].Exe != "8:1:4242" {
		t.Fatalf("a /proc path keeps the kernel's identity: %+v", r.events[1])
	}
	d.onRecord(rawOf(sample(), 0))
	carried(t, r.events[2], "curl", "/usr/bin/curl", "curl")
	equal(t, "a configured program's executable", r.events[2].Exe, "")
	none := unknown()
	none.ExeIno, none.ExeDev = 0, 0
	noKernelPath(&none)
	d.onRecord(rawOf(none, 0))
	equal(t, "no executable", r.events[3].Exe, "")
}

// The forgery through the pump: two executables at one path to one peer make two rows in the
// API's table, each with its own executable.
func TestTwoExecutablesOfOnePathAreTwoRowsThroughThePump(t *testing.T) {
	freshPaths(t)
	d, _ := newPumpRig(t)
	table := api.NewTable(time.Now)
	d.emit = func(e api.Event) { table.Observe(e) }
	carrier, forger := unknown(), unknown()
	carrier.Path, forger.Path = [256]int8{}, [256]int8{}
	setC(carrier.Path[:], "/usr/sbin/tailscaled")
	setC(forger.Path[:], "/usr/sbin/tailscaled")
	forger.ExeIno, forger.ExeDev, forger.Cookie = 77, 44, 78
	d.onRecord(rawOf(carrier, 0))
	d.onRecord(rawOf(forger, 0))
	rows := table.Changed(time.Time{})
	if len(rows) != 2 || rows[0].Path != rows[1].Path || rows[0].Exe == rows[1].Exe {
		t.Fatalf("rows %+v: want two rows of one path, one per executable", rows)
	}
}

// An owner outside the rules file binds with its executable, so two owners of one path are two
// rows; a configured owner binds by its name alone.
func TestOwnerRecordsBindWithTheirExecutable(t *testing.T) {
	r := newOwnersRig(t)
	for c := uint64(1); c <= 3; c++ {
		r.table.AddBytes(c, 100*c, r.clock)
	}
	r.yield(snitchbpf.OwnersOwner{Cookie: 1, ExeIno: 7, ExeDev: 1, Pid: 10}, // curl, configured
		snitchbpf.OwnersOwner{Cookie: 2, ExeIno: 99, ExeDev: 2<<20 | 3, Pid: 20},
		snitchbpf.OwnersOwner{Cookie: 3, ExeIno: 98, ExeDev: 2<<20 | 3, Pid: 30})
	r.exe = map[uint32]string{10: "/usr/bin/curl", 20: "/opt/tool", 30: "/opt/tool"}
	r.tick(0)
	got := map[string]uint64{}
	for _, e := range r.rows {
		got[e.Program+" "+e.Path+" "+e.Exe] = e.BytesSent
	}
	want := map[string]uint64{"curl /usr/bin/curl ": 100, "unknown /opt/tool 2:3:99": 200, "unknown /opt/tool 2:3:98": 300}
	if len(got) != len(want) {
		t.Fatalf("rows %v, want %v", got, want)
	}
	for k, v := range want {
		equal(t, "the bytes of "+k, got[k], v)
	}
}

// A rules file may name a program "unknown" (only "any" is reserved): its owner rows are a
// configured program's and bind without an executable, as its events do.
func TestAConfiguredProgramNamedUnknownBindsWithoutAnExecutable(t *testing.T) {
	r := newOwnersRig(t)
	r.snap.res.Names[1] = api.UnknownProgram // the program of inode 7 on device 1
	r.table.AddBytes(1, 100, r.clock)
	r.yield(snitchbpf.OwnersOwner{Cookie: 1, ExeIno: 7, ExeDev: 1, Pid: 10})
	r.exe = map[uint32]string{10: "/usr/bin/curl"}
	r.tick(0)
	if e := r.row(api.UnknownProgram, "/usr/bin/curl", api.OriginEarlier); e == nil || e.Exe != "" || e.BytesSent != 100 {
		t.Fatalf("the configured program's owner row: %+v, want no executable and 100 bytes", e)
	}
}

// Req 7.7 for the identity on the wire: only the API event's conversion and the owner naming
// make it, and nothing else in the daemon names an API event's or row's Exe, by a selector or as
// a key of an api composite literal, nor the api package's row key type (the tunnel package's own
// Exe type aside, which the tunnel guard pins). So no verdict, rule, map write, learned
// observation, trial or kill switch path reads it. What this source check cannot see: the same as
// the tunnel guard's (reflection, a function value, an encoded line searched as text), and a
// comparison of two whole events or rows (reflect.DeepEqual; == does not compile on them, and an
// api.Key is named, so counted) that never names the field, and a composite literal of an alias
// of an api type (type ev = api.Event; ev{Exe: ...}), which this check does not resolve.
func TestOnlyTheEventAndTheOwnerBindingMakeTheIdentity(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]int{}
	for _, name := range files {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil || strings.HasSuffix(name, "_test.go") {
			continue
		}
		for _, decl := range f.Decls {
			if seen := identityUses(decl); len(seen) > 0 {
				addUses(got, name+":"+declName(decl), seen)
			}
		}
	}
	want := map[string]map[string]int{"apievent.go:toEvent": {"Exe": 1, "exeToken": 1}, "owners.go:name": {"exeToken": 1}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("functions naming the API identity: %v, want %v", got, want)
	}
}

// identityUses counts in n the calls of exeToken, the selectors Exe that are not the tunnel
// package's type, the keys Exe of composite literals of an api type, and the selector api.Key.
func identityUses(n ast.Node) map[string]int {
	seen := map[string]int{}
	ast.Inspect(n, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			if isIdent(n.Fun, "exeToken") {
				seen["exeToken"]++
			}
		case *ast.SelectorExpr:
			if identitySelector(n) {
				seen[n.Sel.Name]++
			}
		case *ast.CompositeLit:
			if k := apiExeKeys(n); k > 0 {
				seen["Exe"] += k
			}
		}
		return true
	})
	return seen
}

// identitySelector reports whether s is a selector Exe that is not the tunnel package's type, or
// api.Key.
func identitySelector(s *ast.SelectorExpr) bool {
	if s.Sel.Name == "Exe" {
		return !isIdent(s.X, "tunnel")
	}
	return s.Sel.Name == "Key" && isIdent(s.X, "api")
}

// apiExeKeys is how many keys Exe a composite literal of an api type sets.
func apiExeKeys(c *ast.CompositeLit) int {
	if t, ok := c.Type.(*ast.SelectorExpr); !ok || !isIdent(t.X, "api") {
		return 0
	}
	n := 0
	for _, el := range c.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok && isIdent(kv.Key, "Exe") {
			n++
		}
	}
	return n
}

func isIdent(e ast.Expr, name string) bool { id, ok := e.(*ast.Ident); return ok && id.Name == name }
