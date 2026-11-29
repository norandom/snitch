// smokefrontend_test.go: smoke group 15 (desktop-split 1.7; requirements 12.2, 12.3, 1.4),
// pinned as text the way smokesplit_test.go reads groups 11 and 12: the driver stages the
// front-end guide's example into the sibling and runs the group once, after group 13 and
// before the lintian step; the group installs the base alone, starts the stand-in, runs the
// example with its answer on standard input only once it listens (a local destination comes
// plain and IPv4-mapped, and neither may ask), and proves the rule.add both by the stand-in's
// own record and by the effective rules read back through the installed client; it changes
// no mode and ends with its evidence. The example itself, and the guide it belongs to, are
// pinned in cmd/snitch (guide_test.go). A red test here stops a smoke from passing for the
// wrong reason; it never touches a connection.
package lsm

import (
	"strings"
	"testing"
)

const (
	// The driver: group 15's line and the staging of the example it runs.
	exampleGroupLine = `group "15 front-end example" "15-front-end-example.sh"`
	exampleStaged    = `docker cp /smoke/frontend-example.sh "$S:/smoke/frontend-example.sh"`
	exampleMount     = `WithMountedFile("/smoke/frontend-example.sh", example)`
	exampleGroupFile = `WithNewFile("/smoke/groups/15-front-end-example.sh", smokeFrontEndExampleScript)`
	exampleFromRepo  = `source.File("scripts/frontend-example.sh")`

	// The group: its script name, the run of the example, the moment the stand-in
	// waits for, the local events it emits (the second in the IPv4-mapped form),
	// the question, and the two proofs of the rule.
	exampleScript  = "smokeFrontEndExampleScript"
	exampleRun     = `printf 'b\n' | /smoke/frontend-example.sh -api "$sock" >"$work/example.out" 2>"$work/example.err" &`
	listeningWait  = `wait_for 20 0.2 grep -qxF 'listening for events' "$work/example.out"`
	localEvent     = `printf 'event curl /usr/bin/curl 192.168.1.1 443 tcp deny-default\n' >&9`
	mappedEvent    = `printf 'event curl /usr/bin/curl ::ffff:192.168.1.1 443 tcp deny-default\n' >&9`
	mappedPassed   = `has "$out" "event: curl to ::ffff:192.168.1.1: a local destination never asks"`
	oneQuestion    = `[ "$(grep -c '^question: ' "$out")" -eq 1 ]`
	questionEvent  = `printf 'event curl /usr/bin/curl %s=%s 443 tcp allow-monitor\n' "$addr" "$name" >&9`
	rulesRequest   = `/usr/bin/snitch api -api "$sock" "$1" </dev/null`
	recordedEdit   = `grep '"type":"rule.add"' "$work/fake.out"`
	effectivesHold = `holds "$rules_now" "\"to\":\"$addr/32\",\"protocol\":\"tcp\",\"port\":443,\"verdict\":\"deny\",\"note\":\"frontend-example "`
)

// TestSmokeDriverStagesAndRunsTheFrontEndExample (12.2): the example is staged into the
// sibling from the mount the module makes of the repository's file, group 15 runs once,
// after group 13 and before the lintian step, and both entries into the smoke (the one
// distro's and the release lane's) hand the example through.
func TestSmokeDriverStagesAndRunsTheFrontEndExample(t *testing.T) {
	driver := commands(smokeScript(t, "smokeDriverScript"))
	inOrder(t, driver, exampleStaged, kdeGroupLine, exampleGroupLine, lintianLoop)
	if strings.Count(driver, exampleGroupLine) != 1 || strings.Count(driver, exampleStaged) != 1 {
		t.Fatalf("the driver runs group 15 %d times and stages the example %d times, want once each",
			strings.Count(driver, exampleGroupLine), strings.Count(driver, exampleStaged))
	}
	src := repoText(t, smokeGoRelPath)
	wants(t, "smoke.go", src, exampleMount, exampleGroupFile)
	if got := strings.Count(src, exampleFromRepo); got != 2 {
		t.Fatalf("smoke.go takes the example from the repository %d times, want twice: Smoke and DebRelease", got)
	}
}

// TestSmokeFrontEndExampleAsksTheStandIn (12.2, 12.3): with the base alone installed, the
// group starts the stand-in as group 11 does, runs the example with its answer on standard
// input, lets the stand-in emit the question only once the example listens, and proves the
// rule.add twice: the stand-in's record of the edit, and the effective rules read back
// through the installed client. The IPv4-mapped local destination (a line the real daemon
// never sends) must be passed over like the plain one, with still one question asked.
func TestSmokeFrontEndExampleAsksTheStandIn(t *testing.T) {
	script := commands(smokeScript(t, exampleScript))
	inOrder(t, script, `dpkg -i /deb.deb`, `/smoke/fakedaemon -api "$sock"`, exampleRun, listeningWait,
		localEvent, mappedEvent, questionEvent, recordedEdit, effectivesHold, `dpkg -P snitch`)
	inOrder(t, script, mappedEvent, oneQuestion,
		`has "$out" "event: curl to 192.168.1.1: a local destination never asks"`, mappedPassed)
	wants(t, "the front-end example group", script,
		`dpkg -s snitch-kde >/dev/null 2>&1 && die "snitch-kde is installed at the start of the group`,
		`[ -x /smoke/frontend-example.sh ] || die "/smoke/frontend-example.sh is not staged as an executable"`,
		rulesRequest, `"verdict":"deny"'`, `"program":"curl"'`, `"port":443'`, `"note":"frontend-example '`,
		`[ ! -s "$work/example.err" ]`)
	if got := strings.Count(script, exampleRun); got != 1 {
		t.Fatalf("the group runs the example %d times, want once", got)
	}
}

// TestSmokeFrontEndExampleEndsWithItsEvidenceAndStaysInMonitorMode: the group's last
// command is its closing say (a script exits with its last command's status, and the
// group ends with a check that fails by design); and it asks no daemon for a mode that is
// not monitor and changes no service by itself.
func TestSmokeFrontEndExampleEndsWithItsEvidenceAndStaysInMonitorMode(t *testing.T) {
	raw := smokeScript(t, exampleScript)
	lines := strings.Split(strings.TrimSuffix(commands(raw), "\n"), "\n")
	if last := lines[len(lines)-1]; !strings.HasPrefix(last, `say "`) {
		t.Fatalf("%s ends with %q, want its closing say", exampleScript, last)
	}
	for _, refused := range modeRefusals {
		if strings.Contains(raw, refused) {
			t.Fatalf("%s contains %q: the smoke runs in monitor mode and changes no service by itself", exampleScript, refused)
		}
	}
}
