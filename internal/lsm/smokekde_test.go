// smokekde_test.go: the KDE package's lintian overrides and its smoke group
// (desktop-split 1.4; requirements 2.2, 2.4, 2.5, 11.2, 11.3), pinned as text:
// what the package overrides is read from packaging/kde/lintian-overrides and
// the record's install line from the KDE tree (debtree_test.go's readers); the
// driver and group 13 are read from .dagger/smoke.go the way smokesplit_test.go
// reads groups 11 and 12. Script pins read the command lines (commands): a
// comment satisfies none of them. Group 13 installs the KDE package over its
// base, proves the dependency refused at another version, files and modes, a
// user's disabling entry kept, the removal leaving the base and its services,
// and the entry back after a reinstall; and it asks systemd for nothing: every
// package-manager command on the KDE package runs through a stand-in systemctl
// whose log must stay empty. A red test here stops a smoke from passing for
// the wrong reason; it never touches a connection.
package lsm

import (
	"slices"
	"strings"
	"testing"
)

const (
	kdeOverridesRelPath = "../../packaging/kde/lintian-overrides"

	// kdeOverrideTags are the tags lintian 2.144 (forky) and 2.129 (26.04)
	// emit for the KDE deb at the error level, and no others: the autostart
	// entry under /etc that is no conffile, and the two uncompressed members
	// every package of this project shares.
	kdeOverrideTags = "file-in-etc-not-marked-as-conffile\nuses-no-compression-for-control-tarball\nuses-no-compression-for-data-tarball"

	// The driver: group 13's line, the script it stages for group 13 to run at
	// the KDE install, the lintian loop and its committed threshold.
	kdeGroupLine = `group "13 KDE package" "13-kde-package.sh"`
	trayStaged   = `docker cp /smoke/groups/8-tray-headless.sh "$S:/smoke/8-tray-headless.sh"`
	lintianLoop  = "for deb in /deb/*.deb; do"
	lintianCall  = `lintian --profile debian --display-info --show-overrides --color never --fail-on error "$deb"`
	lintianPass  = `step "10 lintian: PASS: $(basename "$deb")"`
	kdeScript    = "smokeKdePackageScript"
)

// overrideTags lists the tag lines of a lintian overrides file: the lines that
// are neither comments nor blank.
func overrideTags(text string) []string {
	var tags []string
	for _, line := range strings.Split(text, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			tags = append(tags, trimmed)
		}
	}
	return tags
}

// justification returns the comment block directly above the tag of an
// overrides file as one text: what lintian prints beside the overridden tag.
func justification(t *testing.T, text, tag string) string {
	t.Helper()
	lines := strings.Split(text, "\n")
	i := slices.Index(lines, tag)
	if i < 1 {
		t.Fatalf("%q is not a tag line of the overrides file", tag)
	}
	var block []string
	for i > 0 && strings.HasPrefix(lines[i-1], "#") {
		i--
		block = append([]string{strings.TrimPrefix(lines[i], "# ")}, block...)
	}
	if len(block) == 0 {
		t.Fatalf("the override for %q carries no justification comment above it", tag)
	}
	return strings.Join(block, " ")
}

// TestDebKdeOverridesCoverTheErrorTagsExactly (11.3): the KDE package's
// overrides file names exactly the three error-class tags, each with its
// justification - the first quoting the design's amendment: a regular file,
// because dpkg keeps a conffile on remove and does not restore one a
// maintainer script deleted. Nothing else is overridden: the warning and the
// info tag stay in the record, and an override naming a tag lintian does not
// know is itself an error (alien-tag).
func TestDebKdeOverridesCoverTheErrorTagsExactly(t *testing.T) {
	text := repoText(t, kdeOverridesRelPath)
	want := strings.Split(kdeOverrideTags, "\n")
	if got := overrideTags(text); !slices.Equal(got, want) {
		t.Fatalf("packaging/kde/lintian-overrides overrides %q, want exactly %q", got, want)
	}
	why := strings.ToLower(justification(t, text, want[0]))
	for _, word := range []string{"regular file", "conffile", "remove", "reinstall", "~/.config/autostart"} {
		if !strings.Contains(why, word) {
			t.Fatalf("the justification of %s lacks %q: %q", want[0], word, why)
		}
	}
	for _, tag := range want[1:] {
		if why := strings.ToLower(justification(t, text, tag)); !strings.Contains(why, "compress") {
			t.Fatalf("the justification of %s does not say why the deb is uncompressed: %q", tag, why)
		}
	}
}

// TestDebKdeTreeShipsItsOverridesRecord (11.3): the KDE tree installs the
// committed file, 0644, at the path lintian reads.
func TestDebKdeTreeShipsItsOverridesRecord(t *testing.T) {
	row := debRowNamed(t, "snitch-kde")
	words := installWords(t, row, "/pkg/"+overridesPath)
	if words[2] != "0644" || words[3] != "/src/packaging/kde/lintian-overrides" {
		t.Fatalf("/pkg/%s is installed as %q, want 0644 from /src/packaging/kde/lintian-overrides", overridesPath, words)
	}
}

// TestSmokeDriverChecksEveryPackageFile (11.3): lintian runs once per package
// file - every *.deb the module built - each at the committed threshold and
// each with its own PASS line naming the file; the loop is the smoke's last
// word, after every group, and holds the driver's one lintian call.
func TestSmokeDriverChecksEveryPackageFile(t *testing.T) {
	driver := commands(smokeScript(t, "smokeDriverScript"))
	inOrder(t, driver, kdeGroupLine, lintianLoop, lintianCall, lintianPass)
	wants(t, "the driver", driver, `[ -f "$deb" ] || die "10 lintian: FAIL: /deb holds no package file`,
		`die "10 lintian: FAIL: $(basename "$deb"): an above-threshold tag`)
	if got := strings.Count(driver, "lintian --profile debian"); got != 1 {
		t.Fatalf("the driver calls lintian %d times, want the one call inside the per-file loop", got)
	}
}

// TestSmokeDriverStagesTheKdePackageAndRunsItsGroup (11.2): the KDE deb, named
// from the version the driver reads from its environment, is staged into the
// sibling; group 13 runs once, after group 12's purge and before the lintian
// step; and group 8 is no longer a driver group of its own: its script is
// staged for group 13 to run after the KDE install.
func TestSmokeDriverStagesTheKdePackageAndRunsItsGroup(t *testing.T) {
	driver := commands(smokeScript(t, "smokeDriverScript"))
	inOrder(t, driver, upgradeLine, kdeGroupLine, lintianLoop)
	if strings.Count(driver, kdeGroupLine) != 1 || strings.Contains(driver, `group "8 `) {
		t.Fatalf("the driver runs group 13 %d times and groups 8 by itself %d times, want once and never (group 13 runs it)",
			strings.Count(driver, kdeGroupLine), strings.Count(driver, `group "8 `))
	}
	wants(t, "the driver", driver, `docker cp "/deb/$KDEFILE" "$S:/kde.deb"`, trayStaged)
	wants(t, "smoke.go", repoText(t, smokeGoRelPath),
		`WithEnvVariable("KDEFILE", "snitch-kde_"+strings.TrimPrefix(version, "v")+"_all.deb")`,
		`WithNewFile("/smoke/groups/13-kde-package.sh", smokeKdePackageScript)`,
		`WithMountedDirectory("/deb", deb)`)
}

// TestSmokeTrayHeadlessBelongsAfterTheKdeInstall (2.2): group 8's script
// refuses to run unless the KDE package is installed and says in its verdict
// that it ran with it, so the log is honest about when the exercise ran.
func TestSmokeTrayHeadlessBelongsAfterTheKdeInstall(t *testing.T) {
	script := commands(smokeScript(t, "smokeTrayHeadlessScript"))
	inOrder(t, script, `dpkg -s snitch-kde > /tmp/g8.kde.s`, `grep -q "^Status: install ok installed" /tmp/g8.kde.s`,
		`su - tray -c 'exec dbus-run-session -- bash /smoke/tray-check.sh`, `say "with snitch-kde installed: the installed tray registered its item`)
}

// TestSmokeKdeGroupRefusesInstallsAgainstAnotherBase (2.1, 11.2): the group
// first makes a host of the released base, demands both package managers'
// refusal there and that nothing was laid - and only then installs its own
// base and the KDE package over it.
func TestSmokeKdeGroupRefusesInstallsAgainstAnotherBase(t *testing.T) {
	script := commands(smokeScript(t, kdeScript))
	inOrder(t, script, `dpkg -i /old.deb </dev/null`, `through_stub /tmp/g13.apt.out apt-get install --assume-yes /kde.deb`, `[ "$rc" -eq 100 ]`,
		`through_stub /tmp/g13.dpkg.out dpkg -i /kde.deb`, `[ ! -e "$autostart" ] || die "the refused install laid the autostart entry"`,
		`dpkg -P snitch </dev/null >/tmp/g13.oldpurge.out`, `dpkg -i /deb.deb </dev/null`, `through_stub /tmp/g13.install.out dpkg -i /kde.deb`)
	wants(t, "the KDE group", script, `grep -qF "Depends: snitch (= $PKGVER) but $oldver"`,
		`grep -qF "installing snitch-kde would break snitch"`, `[ "$depends" = "snitch (= $PKGVER)" ]`)
}

// TestSmokeKdeGroupRemovesAndInstallsAgain (2.2, 2.5): after the install the
// group removes the package and demands every file gone and no config-files
// state, installs it again and demands the entry back byte-equal to the deb's
// member, then purges it and the base.
func TestSmokeKdeGroupRemovesAndInstallsAgain(t *testing.T) {
	script := commands(smokeScript(t, kdeScript))
	inOrder(t, script, `through_stub /tmp/g13.remove.out dpkg -r snitch-kde`, `[ -z "$gone" ] || die "still on disk after the removal`,
		`*" not-installed") ;;`, `through_stub /tmp/g13.again.out dpkg -i /kde.deb`, `|| die "$f did not come back byte-equal to the deb's member"`,
		`through_stub /tmp/g13.purge.out dpkg -P snitch-kde`, `dpkg -P snitch </dev/null >/tmp/g13.basepurge.out`)
	wants(t, "the KDE group", script, `base_intact "after the removal"`, `dpkg -s snitch >/dev/null 2>&1 && die "the base survived its purge"`)
}

// TestSmokeKdeGroupKeepsTheUsersDisablingEntry (2.4): a user's entry that
// hides the tray is written before anything is installed and demanded back -
// the same bytes, owner and mode, alone in its directory - after the install,
// the upgrade and the removal.
func TestSmokeKdeGroupKeepsTheUsersDisablingEntry(t *testing.T) {
	script := commands(smokeScript(t, kdeScript))
	inOrder(t, script, `Hidden=true`, `sha256sum snitch-tray.desktop) > /tmp/g13.home.sha`, `dpkg -i /old.deb </dev/null`,
		`through_stub /tmp/g13.install.out dpkg -i /kde.deb`, `home_kept "after the install"`, `through_stub /tmp/g13.upgrade.out dpkg -i /kde.deb`,
		`home_kept "after the upgrade"`, `through_stub /tmp/g13.remove.out dpkg -r snitch-kde`, `home_kept "after the removal"`)
	wants(t, "the KDE group", script, `sha256sum -c /tmp/g13.home.sha >/dev/null`, `! -name snitch-tray.desktop`)
	// The entry predates every install of the KDE package, as on a host where
	// the tray was turned off once.
	before, _, ok := strings.Cut(script, `sha256sum snitch-tray.desktop) > /tmp/g13.home.sha`)
	if !ok || strings.Contains(before, "dpkg -i /kde.deb") || strings.Contains(before, "apt-get install") {
		t.Fatal("the KDE package is installed before the user's disabling entry exists, or the entry is no longer checksummed")
	}
}

// TestSmokeKdeGroupProvesFilesThenTheTray (2.2, 2.3, 2.6): the payload table
// the group checks is exactly what the KDE tree installs; dpkg's control files
// of the package are its list and the checksums alone; the tray's headless
// exercise (group 8's script) runs after the install and before the removal.
func TestSmokeKdeGroupProvesFilesThenTheTray(t *testing.T) {
	raw := smokeScript(t, kdeScript)
	tree, table := treePayload(t, debRowNamed(t, "snitch-kde")), freshInstallTable(t, raw)
	slices.Sort(tree)
	slices.Sort(table)
	if !slices.Equal(tree, table) {
		t.Fatalf("the KDE group's payload table and the tree disagree:\n tree:  %q\n table: %q", tree, table)
	}
	script := commands(raw)
	inOrder(t, script, `through_stub /tmp/g13.install.out dpkg -i /kde.deb`, `bash /smoke/8-tray-headless.sh </dev/null`,
		`through_stub /tmp/g13.remove.out dpkg -r snitch-kde`)
	wants(t, "the KDE group", script, `[ "$control" = "list md5sums " ]`, `cmp -s /tmp/g13.files.want /tmp/g13.files.got`)
}

// bareKdeOperations returns the command lines that install, reinstall or
// remove the KDE package, or run apt on it, without the stand-in.
func bareKdeOperations(script string) []string {
	var bare []string
	for _, line := range strings.Split(script, "\n") {
		if strings.HasPrefix(line, "through_stub ") {
			continue
		}
		if strings.Contains(line, "dpkg -i /kde.deb") || strings.Contains(line, "dpkg -r snitch-kde") ||
			strings.Contains(line, "dpkg -P snitch-kde") || strings.Contains(line, "apt-get install") {
			bare = append(bare, line)
		}
	}
	return bare
}

// systemctlUsesOutsideTheReads returns the command lines that still name
// systemctl once the stand-in's lookup, file and hand-over, the words about it
// and the group's own is-enabled reads are taken out: any other use of the
// command, in a substitution or after a PATH prefix alike.
func systemctlUsesOutsideTheReads(script string) []string {
	allowed := []string{`command -v systemctl`, `no systemctl on PATH`, `for the systemctl stand-in`,
		`"$stubbin/systemctl"`, `real_systemctl`, `systemctl is-enabled "$u"`}
	var uses []string
	for _, line := range strings.Split(script, "\n") {
		rest := line
		for _, a := range allowed {
			rest = strings.ReplaceAll(rest, a, "")
		}
		if strings.Contains(rest, "systemctl") {
			uses = append(uses, line)
		}
	}
	return uses
}

// stubOnlyLogs fails unless the stand-in systemctl's body is the log line and
// the hand-over to the real one: it answers nothing itself.
func stubOnlyLogs(t *testing.T, raw string) {
	t.Helper()
	_, rest, ok := strings.Cut(raw, "<<STUB\n")
	body, _, ok2 := strings.Cut(rest, "\nSTUB\n")
	if !ok || !ok2 || strings.Contains(body, "exit") || !strings.Contains(body, `>> "$stublog"`) {
		t.Fatal("the stand-in systemctl no longer only logs and hands over: it must answer nothing itself")
	}
}

// refusesModes fails naming the first mode or service state a script asks for:
// the smoke runs in monitor mode and changes no service by itself.
func refusesModes(t *testing.T, name, raw string) {
	t.Helper()
	for _, refused := range modeRefusals {
		if strings.Contains(raw, refused) {
			t.Fatalf("%s contains %q: the smoke runs in monitor mode and changes no service by itself", name, refused)
		}
	}
}

// TestSmokeKdeGroupAsksSystemdForNothing (2.6): every package-manager command
// on the KDE package runs through the stand-in systemctl - a pure logger that
// hands every call to the real one and answers nothing itself - and each is
// followed by the demand that its log be empty before the next such command
// resets the log; no command starts, stops, enables or disables a unit or asks
// for a mode, and the group's only other use of systemctl is its own reads.
func TestSmokeKdeGroupAsksSystemdForNothing(t *testing.T) {
	raw := smokeScript(t, kdeScript)
	script := commands(raw)
	parts := strings.Split(script, "through_stub /tmp/")
	if len(parts) < 2 {
		t.Fatal("the KDE group runs no package-manager command through the stand-in")
	}
	for i, part := range parts[1:] {
		if !strings.Contains(part, `asked_nothing "`) {
			t.Fatalf("the KDE group's command %d through the stand-in is not followed by its empty-log demand before the next one: what it asked of systemd would go unread", i+1)
		}
	}
	if bare := bareKdeOperations(script); len(bare) > 0 {
		t.Fatalf("commands on the KDE package bypass the stand-in: %q", bare)
	}
	stubOnlyLogs(t, raw)
	if uses := systemctlUsesOutsideTheReads(script); len(uses) > 0 {
		t.Fatalf("the KDE group uses systemctl outside the stand-in and its is-enabled reads: %q", uses)
	}
	refusesModes(t, "the KDE group", raw)
}
