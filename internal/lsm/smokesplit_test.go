// smokesplit_test.go: the two smoke groups desktop-split adds to the package
// smoke (desktop-split 1.3; requirements 1.3, 1.4, 1.6, 11.2), pinned as text:
// the smoke is a pipeline script this package cannot import, so the tests read
// .dagger/smoke.go and .dagger/pins.go as the text they are. Script pins read
// the command lines (commands): a comment satisfies none of them. Group 11
// installs the base alone and must refuse every desktop file and every
// session-bus, desktop or graphical package an install with recommended
// packages would pull in; group 12 upgrades the released 1.2.0 package,
// checked against a digest pinned in the module before anything installs it,
// and only ever as an upgrade. Both stay in monitor mode: a script that asked
// for another mode, or changed a service state by itself, is refused here.
package lsm

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	pinsGoRelPath = "../../.dagger/pins.go"

	// The sha256 the release sidecar snitch_1.2.0_amd64.deb.sha256 publishes
	// for the released package (verified against the download, 2026-11-28),
	// and the release asset it belongs to.
	releasedSHA256 = "c0d613f377c7f65493ad3997c95947c8b61de90d011c4a8c11fc6a6c9408bc44"
	releasedAsset  = "https://github.com/norandom/snitch/releases/download/v1.2.0/snitch_1.2.0_amd64.deb"

	// The driver's group lines: the new groups follow group 9's purge and
	// precede the lintian step.
	purgeGroup    = `group "9 boot setting" "9-boot-setting.sh"`
	baseAloneLine = `group "11 base alone" "11-base-alone.sh"`
	upgradeLine   = `group "12 upgrade from 1.2.0" "12-upgrade.sh"`
	lintianStep   = "lintian --profile debian"

	// The simulated install with recommended packages, resolved against an
	// empty status (a host with nothing installed): the base is the claim,
	// the released package the control.
	emptyStatus  = "-o Dir::State::status=/dev/null"
	simulateBase = "apt-get install --simulate --assume-yes --install-recommends " + emptyStatus + " /deb.deb"
	simulateOld  = "apt-get install --simulate --assume-yes --install-recommends " + emptyStatus + " /old.deb"

	// What the upgrade's postinst may ask of systemd, in order.
	upgradeCalls = `printf '%s\n' daemon-reload "is-active --quiet snitchd.service" "try-restart snitchd.service" | cmp -s - "$stublog"`

	// Group 12's direction assertion, the whole command line, and the command
	// lines it stands between: the version read from the released package, and
	// the group's first write. Only a deb that sorts above is an upgrade.
	oldverLine = `oldver=$(dpkg-deb -f /old.deb Version) || die "/old.deb is not a deb this dpkg can read"`
	refuseLine = `dpkg --compare-versions "$PKGVER" gt "$oldver" || die "the deb under test is $PKGVER, not above the released $oldver: no upgrade to prove (tag above $oldver)"`
	firstWrite = `install -d -m 0755 /etc/snitch`
)

// modeRefusals are texts neither new group may contain: the modes and the
// requests that are not monitor, and service states a group must leave to the
// package's own maintainer scripts.
var modeRefusals = []string{
	"-mode", "enforce", "default deny", "--keep", `"trial"`,
	"systemctl start", "systemctl restart", "systemctl enable", "systemctl disable",
}

// stringConst returns the string constant name of a Go source file of the
// pipeline module, read as the compiler reads it.
func stringConst(t *testing.T, relPath, name string) string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), relPath, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("%s does not parse: %v", relPath, err)
	}
	found := ""
	ast.Inspect(file, func(node ast.Node) bool {
		spec, ok := node.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, ident := range spec.Names {
			if ident.Name == name {
				found = unquote(t, spec.Values[i])
			}
		}
		return true
	})
	if found == "" {
		t.Fatalf("%s no longer declares the string constant %s", relPath, name)
	}
	return found
}

// unquote reads a string literal of Go source.
func unquote(t *testing.T, expr ast.Expr) string {
	t.Helper()
	literal, ok := expr.(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		t.Fatalf("the pin is not a string literal: %s", types.ExprString(expr))
	}
	text, err := strconv.Unquote(literal.Value)
	if err != nil {
		t.Fatalf("the pin's literal does not unquote: %v", err)
	}
	return text
}

// smokeScript returns one script of .dagger/smoke.go, as the text it is.
func smokeScript(t *testing.T, name string) string {
	t.Helper()
	return rawConst(t, repoText(t, smokeGoRelPath), name)
}

// inOrder fails unless every part occurs in text, each after the one before.
func inOrder(t *testing.T, text string, parts ...string) {
	t.Helper()
	at := 0
	for _, part := range parts {
		i := strings.Index(text[at:], part)
		if i < 0 {
			t.Fatalf("%q is missing, or does not follow the part before it (looked from offset %d)", part, at)
		}
		at += i + len(part)
	}
}

// commands returns the command lines of a shell script, each as it stands:
// comments and blank lines dropped, so the pins read what the script runs and
// not what it says.
func commands(script string) string {
	var lines []string
	for _, line := range strings.Split(script, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

// wants fails naming the first text the script does not contain.
func wants(t *testing.T, name, script string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if !strings.Contains(script, text) {
			t.Fatalf("%s no longer contains %q", name, text)
		}
	}
}

// standsBetween fails unless exact is a whole command line at column 0,
// directly after before and directly before after: only then does its die end
// the script - a comment runs nothing, a subshell or a function ends inside.
func standsBetween(t *testing.T, script, before, exact, after string) {
	t.Helper()
	lines := strings.Split(script, "\n")
	i := slices.Index(lines, exact)
	if i < 1 || i+1 >= len(lines) || lines[i-1] != before || lines[i+1] != after {
		t.Fatalf("%q is not the top-level command between %q and %q: commented out, wrapped in a subshell or a function, or moved", exact, before, after)
	}
}

// TestPinsReleasedDeb (1.6, 11.2): the package the upgrade group starts from
// is the released 1.2.0 deb, pinned where every pipeline input is pinned: the
// URL names the release asset, the digest is its sidecar's, so a replaced
// asset cannot enter the smoke.
func TestPinsReleasedDeb(t *testing.T) {
	if url, digest := stringConst(t, pinsGoRelPath, "oldDebURL"), stringConst(t, pinsGoRelPath, "oldDebSHA256"); url != releasedAsset || digest != releasedSHA256 {
		t.Fatalf("the released package is pinned as %q / %q, want %q / %q", url, digest, releasedAsset, releasedSHA256)
	}
}

// TestSmokeDriverChecksThePinBeforeStagingTheOldDeb (11.2): the driver fetches
// the released deb once, checks it against the PINNED digest with
// `sha256sum -c`, stages it into the sibling and only then runs the upgrade
// group, once: no second run can reach the old deb before the check, and the
// release sidecar is never fetched, so nothing downloaded vouches for itself.
func TestSmokeDriverChecksThePinBeforeStagingTheOldDeb(t *testing.T) {
	driver := commands(smokeScript(t, "smokeDriverScript"))
	inOrder(t, driver, `-o /tmp/old.deb "$OLDDEB_URL"`, `"$OLDDEB_SHA256" /tmp/old.deb | sha256sum -c -`, `"$S:/old.deb"`, upgradeLine)
	if strings.Count(driver, upgradeLine) != 1 {
		t.Fatalf("the driver runs the upgrade group %d times, want once, after the check", strings.Count(driver, upgradeLine))
	}
	if n := strings.Count(commands(driver), "curl "); n != 1 {
		t.Fatalf("the driver fetches %d things, want the released deb alone", n)
	}
	if strings.HasSuffix(stringConst(t, pinsGoRelPath, "oldDebURL"), ".sha256") {
		t.Fatal("the driver would fetch the release sidecar: the digest must come from pins.go, not from the download")
	}
	wants(t, "smoke.go", repoText(t, smokeGoRelPath),
		`WithEnvVariable("OLDDEB_URL", oldDebURL)`, `WithEnvVariable("OLDDEB_SHA256", oldDebSHA256)`)
}

// TestSmokeDriverRunsTheNewGroupsAfterThePurge (11.2): both groups run in the
// sibling once each, after group 9's purge and before the lintian step, which
// judges the deb file in the driver; each is mounted under the name the driver
// runs it by.
func TestSmokeDriverRunsTheNewGroupsAfterThePurge(t *testing.T) {
	driver := commands(smokeScript(t, "smokeDriverScript"))
	inOrder(t, driver, purgeGroup, baseAloneLine, upgradeLine, lintianStep)
	for _, line := range []string{baseAloneLine, upgradeLine} {
		if strings.Count(driver, line) != 1 {
			t.Fatalf("the driver runs %s %d times, want once", line, strings.Count(driver, line))
		}
	}
	src := repoText(t, smokeGoRelPath)
	wants(t, "smoke.go", src, `"/smoke/groups/11-base-alone.sh", smokeBaseAloneScript)`, `"/smoke/groups/12-upgrade.sh", smokeUpgradeScript)`)
}

// TestSmokeBaseAloneRefusesTheDesktop (1.3, 11.2): group 11 simulates the
// install with recommended packages before the package is installed, so the
// list is the whole install; it refuses the design's four name patterns,
// proves the scan is not blind with the released package, and looks for
// desktop files in the package's list and in the two directories themselves.
func TestSmokeBaseAloneRefusesTheDesktop(t *testing.T) {
	script := commands(smokeScript(t, "smokeBaseAloneScript"))
	inOrder(t, script, simulateBase, `dpkg -i /deb.deb`)
	wants(t, "the base-alone group", script, `for pat in dbus libx libwayland plasma; do`, simulateOld,
		`dpkg -L snitch`, `^/etc/xdg(/|$)|^/usr/share/applications(/|$)|\.desktop$`,
		`for dir in /etc/xdg /usr/share/applications; do`, `dpkg -S "$f"`)
}

// TestSmokeBaseAloneAsksTheStandIn (1.4): with only the base installed, the
// terminal verbs and the daemon's own verbs answer the stand-in daemon on the
// socket they are given, through the binary the package laid.
func TestSmokeBaseAloneAsksTheStandIn(t *testing.T) {
	script := commands(smokeScript(t, "smokeBaseAloneScript"))
	inOrder(t, script, `dpkg -i /deb.deb`, `/smoke/fakedaemon -api "$sock"`, `status_is "$sock" allow`, `dpkg -P snitch`)
	wants(t, "the base-alone group", script, `status_is "$work/absent.sock" down`, `/usr/bin/snitch default allow -api "$sock"`,
		`/usr/bin/snitch default </dev/null`, `/usr/local/sbin/snitchd -version`,
		`/usr/local/sbin/snitchd check -rules /etc/snitch/rules.toml`)
}

// TestSmokeUpgradeKeepsTheFilesAndRestartsTheDaemon (1.5, 1.6): the group
// refuses, before it writes anything and as a top-level command, a deb under
// test that does not sort above the released package - it can only ever pass
// as an upgrade - then installs the released package over files the
// deployment authored, demands them back byte for byte after the upgrade, and
// proves the restart of a running daemon the way group 9 proves update-grub:
// a stand-in systemctl answers the running question and the restart and hands
// everything else to the real one, in exactly three calls.
func TestSmokeUpgradeKeepsTheFilesAndRestartsTheDaemon(t *testing.T) {
	script := commands(smokeScript(t, "smokeUpgradeScript"))
	standsBetween(t, script, oldverLine, refuseLine, firstWrite)
	inOrder(t, script, firstWrite, `dpkg -i --force-confdef --force-confold /old.deb`, `[ -f /usr/share/applications/snitch-tray.desktop ]`,
		`PATH="$stubbin:$PATH" dpkg -i --force-confdef --force-confold /deb.deb`, `sha256sum -c /tmp/g12.authored.sha`,
		`snitch: restarted snitchd.service to run the installed version`, upgradeCalls,
		`[ ! -e /usr/share/applications/snitch-tray.desktop ]`, `dpkg -P snitch`)
	wants(t, "the upgrade group", script, `exec "$real_systemctl" "\$@"`, `/usr/local/sbin/snitchd -version`, `dpkg --audit`, `dpkg -s snitch-kde`)
	if strings.Contains(script, "downgrade") || strings.Count(script, "dpkg --compare-versions") != 1 {
		t.Fatal("the upgrade group compares versions more than once or speaks of a downgrade: no path may take the package to the released version or below")
	}
}

// TestSmokeNewGroupsEndWithTheirEvidence: the last command of each new group
// is its closing say. A script exits with its last command's status, and the
// groups end with checks that fail by design: a closing line elsewhere is a FAIL.
func TestSmokeNewGroupsEndWithTheirEvidence(t *testing.T) {
	for _, name := range []string{"smokeBaseAloneScript", "smokeUpgradeScript", kdeScript} {
		lines := strings.Split(strings.TrimSuffix(commands(smokeScript(t, name)), "\n"), "\n")
		if last := lines[len(lines)-1]; !strings.HasPrefix(last, `say "`) {
			t.Fatalf("%s ends with %q, want its closing say", name, last)
		}
	}
}

// TestSmokeNewGroupsStayInMonitorMode: neither new group asks any daemon for
// a mode that is not monitor, nor changes a service state by itself; the
// upgrade's stand-in answers only the running question and the restart.
func TestSmokeNewGroupsStayInMonitorMode(t *testing.T) {
	for _, name := range []string{"smokeBaseAloneScript", "smokeUpgradeScript"} {
		script := smokeScript(t, name)
		for _, refused := range modeRefusals {
			if strings.Contains(script, refused) {
				t.Fatalf("%s contains %q: the smoke runs in monitor mode and changes no service by itself", name, refused)
			}
		}
	}
	wants(t, "the stand-in systemctl", stubBody(t), `"is-active --quiet snitchd.service") exit 0 ;;`, `"try-restart snitchd.service") exit 0 ;;`)
	if got := strings.Count(stubBody(t), "exit 0 ;;"); got != 2 {
		t.Fatalf("the stand-in systemctl answers %d calls itself, want the running question and the restart only", got)
	}
}

// stubBody returns the text of the systemctl stand-in the upgrade group
// writes, between the markers of its heredoc.
func stubBody(t *testing.T) string {
	t.Helper()
	_, body, ok := strings.Cut(smokeScript(t, "smokeUpgradeScript"), "<<STUB\n")
	if !ok {
		t.Fatal("the upgrade group no longer writes its systemctl stand-in through a STUB heredoc")
	}
	body, _, ok = strings.Cut(body, "\nSTUB\n")
	if !ok {
		t.Fatal("the stand-in's STUB heredoc never ends")
	}
	return body
}
