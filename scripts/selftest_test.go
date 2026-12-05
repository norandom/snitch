// selftest_test.go runs the replay selftests of the root-check helpers beside it: the checks of
// scripts/owners-check.sh (desktop-split 2.7) and scripts/tunnel-check.sh (desktop-split
// increment 5) over their fixtures (owners-check-fixtures, tunnel-check-fixtures): API replies
// written by hand in the daemon's shapes, none captured from a daemon. Each case is held to what
// its cases file names (owners-check: the verdict; tunnel-check: the exact failing check ids).
// The checks themselves run only as root on
// the dev VM (sudo scripts/root-checks.sh); this is the part of them that needs no root, no
// daemon and no kernel program, so `go test ./...` and the pipeline's go check run it.
//
// Fail-safe implications: none. The selftests read the fixtures and write only a temporary
// directory; nothing here starts a daemon, opens a socket of the daemon's or touches the network.
package scripts

import (
	"os"
	"os/exec"
	"regexp"
	"testing"
)

// verdictLine is the selftests' last line: how many cases ran and how many did not give the
// verdict their line names.
var verdictLine = regexp.MustCompile(`(?m)^selftest: ([0-9]+) cases, 0 not as expected$`)

func TestOwnersCheckSelftest(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("owners-check.sh refuses to run as root")
	}
	selftest(t, "owners-check.sh")
}

func TestTunnelCheckSelftest(t *testing.T) { selftest(t, "tunnel-check.sh") }

// selftest runs one helper's selftest with bash and python3 (the helpers' own dependencies) and
// fails with the whole output unless every case gave its verdict.
func selftest(t *testing.T, script string) {
	t.Helper()
	for _, tool := range []string{"bash", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s needs %s, which is not installed here", script, tool)
		}
	}
	out, err := exec.Command("bash", script, "selftest").CombinedOutput()
	if err != nil || !verdictLine.Match(out) {
		t.Fatalf("%s selftest: %v\n%s", script, err, out)
	}
	t.Logf("%s", verdictLine.Find(out))
}
