package tunnel

import (
	"go/parser"
	"go/token"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// allowedImports are the non-standard packages the tunnel package may import itself.
var allowedImports = map[string]bool{
	"github.com/norandom/snitch/internal/ask":      true, // ask.Local, the clients' local network
	"github.com/norandom/snitch/internal/clean":    true, // the definition of text that may be shown
	"github.com/norandom/snitch/internal/contract": true,
	"golang.org/x/sys/unix":                        true, // pidfd and the tun ioctl (netns.go), rtnetlink sockets (rtnetlink.go)
}

// forbiddenDeps are the packages on the decision side: neither the package nor anything it
// depends on may reach them, so a class has no path into a rule decision (7.7).
var forbiddenDeps = []string{
	"github.com/norandom/snitch/internal/rules",
	"github.com/norandom/snitch/internal/bpf",
	"github.com/norandom/snitch/cmd/",
	"github.com/cilium/ebpf",
}

func TestDirectImportsAreAllowed(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		seen++
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if strings.Contains(path, ".") && !allowedImports[path] {
				t.Errorf("%s imports %s, outside the allowlist", name, path)
			}
		}
	}
	if seen < 4 {
		t.Fatalf("checked %d files, want the package's four or more", seen)
	}
}

func TestNoDependencyReachesTheDecision(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	deps := strings.Fields(string(out))
	if len(deps) < 10 || deps[len(deps)-1] != "github.com/norandom/snitch/internal/tunnel" {
		t.Fatalf("unexpected dependency list: %q", deps)
	}
	for _, d := range deps {
		for _, f := range forbiddenDeps {
			if d == f || strings.HasPrefix(d, f+"/") || (strings.HasSuffix(f, "/") && strings.HasPrefix(d, f)) {
				t.Errorf("the package depends on %s", d)
			}
		}
	}
}
