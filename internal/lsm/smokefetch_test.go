// smokefetch_test.go: how the smoke's driver fetches the released 1.2.0 deb
// (desktop-split, the follow-up the first 1.4 lane run queued; requirement
// 11.2). That fetch is the one network step the engine does not cache, and
// that lane was lost to it: a connection that sat 150 s and was then reset
// (curl 35), behind a curl with neither a timeout nor a retry. The pins read
// the fetch as curl reads it, the command line alone - comments dropped
// (commands) - and want one top-level command line, exactly this one: curl
// applies a repeated option last-one-wins, so a second `--retry 0` or a
// stray option must fail as surely as a dropped timeout. The digest check
// must still stand between the fetch and the staging, the die line must
// still name the URL, and the comment above the fetch must still state the
// worst case its flags add up to, so the lane's bound is written where its
// numbers are. A red test here stops a release lane from hanging, or from
// staging a deb nothing checked; it never touches a connection.
package lsm

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	// The fetch of the released deb, the whole command line as it must
	// stand in the driver: 20 s to connect, 300 s for one attempt, five
	// retries 3 s apart on every error, none decided once 600 s have
	// passed. Not -s: it mutes curl's own "Retrying in 3 seconds"
	// notice, and the lane's log then shows only what failed, never that
	// it was retried.
	fetchLine = `curl -fL --no-progress-meter --connect-timeout 20 --max-time 300 --retry 5 --retry-delay 3 --retry-max-time 600 --retry-all-errors -o /tmp/old.deb "$OLDDEB_URL"`

	// How a failed fetch ends the script. The driver runs without -e, so
	// nothing else would stop it here, and the line names the URL.
	fetchDie = ` || die "stage: the released 1.2.0 deb could not be fetched from $OLDDEB_URL"`

	// Around the fetch: the driver's EXIT trap before it, then the digest
	// check against the pin, its own die, and the staging into the sibling.
	driverTrap  = `trap cleanup EXIT`
	digestCheck = `printf '%s  %s\n' "$OLDDEB_SHA256" /tmp/old.deb | sha256sum -c - >/dev/null \`
	digestDie   = `|| die "stage: the fetched 1.2.0 deb is not the pinned release (sha256 mismatch)"`
	stageOldDeb = `docker cp /tmp/old.deb "$S:/old.deb"`
)

// fetchCommandLine returns the driver's one curl command, as it stands.
func fetchCommandLine(t *testing.T) string {
	t.Helper()
	var found []string
	for _, line := range strings.Split(commands(smokeScript(t, "smokeDriverScript")), "\n") {
		if strings.Contains(line, "curl ") {
			found = append(found, line)
		}
	}
	if len(found) != 1 {
		t.Fatalf("the driver runs %d curl commands, want the fetch of the released deb alone: %q", len(found), found)
	}
	return found[0]
}

// TestSmokeDriverFetchIsOneBoundedCommand (11.2): the released deb is
// fetched by one command line, exactly this one, a top-level command whose
// die ends the script: both timeouts, the retry count, its delay and its
// window, and retries on every error - curl treats a timeout as transient
// by itself, not the reset that lost the 1.4 lane. The whole line is
// pinned, not its parts: curl reads a repeated option last-one-wins, so
// "--retry 5 --retry 0" carries the retry and has none, and any option
// added here is a change in what the lane trusts.
func TestSmokeDriverFetchIsOneBoundedCommand(t *testing.T) {
	driver := commands(smokeScript(t, "smokeDriverScript"))
	standsBetween(t, driver, driverTrap, fetchLine+fetchDie, digestCheck)
}

// TestSmokeDriverFetchIsCheckedBeforeItIsStaged (11.2): what the retries
// bring back is the same unchecked download as before, so the digest check
// and its die stand directly after the fetch and before the staging and the
// upgrade group: nothing reaches the sibling unchecked, and a partial file
// or a stand-in cannot pass as the released package.
func TestSmokeDriverFetchIsCheckedBeforeItIsStaged(t *testing.T) {
	driver := commands(smokeScript(t, "smokeDriverScript"))
	inOrder(t, driver, fetchLine+fetchDie, digestCheck, digestDie, stageOldDeb, upgradeLine)
}

// TestSmokeDriverFetchFailureNamesTheURL (11.2): the fetch ends the script
// itself (the driver runs without -e) and its die names the URL from the
// environment, the way every value the scripts take does, so the log of a
// failed lane says what could not be fetched from where - and nothing
// follows the die that could let the line succeed.
func TestSmokeDriverFetchFailureNamesTheURL(t *testing.T) {
	command, failure, ok := strings.Cut(fetchCommandLine(t), ` || die "`)
	if !ok {
		t.Fatalf("the fetch of the released deb does not end the script with a die: %q", command)
	}
	text := strings.TrimSuffix(failure, `"`)
	if text == failure || !strings.Contains(text, "$OLDDEB_URL") {
		t.Fatalf("the fetch's die is %q: want it to name the URL, $OLDDEB_URL, and to end there", failure)
	}
}

// secondsOf returns the value option carries in the pinned fetch line: one
// whole number of seconds, found as curl finds it, word for word (--retry
// is not --retry-delay).
func secondsOf(t *testing.T, option string) int {
	t.Helper()
	words := strings.Fields(fetchLine)
	i := slices.Index(words, option)
	if i < 0 || i+1 >= len(words) {
		t.Fatalf("the fetch line carries no value for %s", option)
	}
	seconds, err := strconv.Atoi(words[i+1])
	if err != nil || seconds < 1 {
		t.Fatalf("%s is %q in the fetch line, want a whole number of seconds from 1 up", option, words[i+1])
	}
	return seconds
}

// commentAbove returns the comment block directly above a line of a script,
// as one text.
func commentAbove(t *testing.T, script, line string) string {
	t.Helper()
	lines := strings.Split(script, "\n")
	i := slices.Index(lines, line)
	if i < 1 {
		t.Fatalf("%q is not a line of the script", line)
	}
	var block []string
	for i > 0 && strings.HasPrefix(lines[i-1], "#") {
		i--
		block = append([]string{strings.TrimPrefix(lines[i], "# ")}, block...)
	}
	if len(block) == 0 {
		t.Fatalf("the line %q carries no comment above it", line)
	}
	return strings.Join(block, " ")
}

// TestSmokeDriverFetchCommentStatesItsBound (11.2): the comment above the
// fetch states the worst case its flags add up to. curl resets --max-time
// for every attempt, so six stalled attempts would be half an hour, and it
// decides a retry before that retry's pause: an attempt that fails just
// inside --retry-max-time is retried after the whole of --retry-delay, and
// the retry runs its full --max-time. The bound is the window, one pause
// and one attempt. (A 503's Retry-After names its own pause, and one that
// would not fit in the window is not slept at all.) Read from the pinned
// flags, the number cannot drift from them.
func TestSmokeDriverFetchCommentStatesItsBound(t *testing.T) {
	bound := secondsOf(t, "--retry-max-time") + secondsOf(t, "--retry-delay") + secondsOf(t, "--max-time")
	why := commentAbove(t, smokeScript(t, "smokeDriverScript"), fetchLine+fetchDie)
	if want := fmt.Sprintf(" %d s", bound); !strings.Contains(why, want) {
		t.Fatalf("the comment above the fetch does not state its worst case, %d s (--retry-max-time plus --retry-delay plus --max-time): %q", bound, why)
	}
}
