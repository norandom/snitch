// smokekdepred_test.go: the predicates of smoke group 13 that carry its
// requirements (desktop-split 1.4; requirements 2.2, 2.3, 2.5, 2.6), pinned as
// the lines they are. smokekde_test.go pins the call sites and the die texts,
// and a gutted predicate under an intact die text passed there; so each reader
// here returns the body of one function or loop as the script runs it, and a
// pin speaks only about the lines between the header and the end. A red test
// here stops a smoke from passing for the wrong reason; it never touches a
// connection.
package lsm

import (
	"slices"
	"strings"
	"testing"
)

// The headers and ends of the blocks these pins read, as the script writes them.
const (
	askedHeader  = "asked_nothing() { # asked_nothing <moment>"
	intactHeader = "base_intact() { # base_intact <moment>"
	unitsLoop    = "for u in snitchd.service snitchd-trial-boot.service; do"
	tableLoop    = "while read -r want_mode f; do"
	entriesLoop  = `for f in "$autostart" "$launcher"; do`
	installAgain = `through_stub /tmp/g13.again.out dpkg -i /kde.deb`
	askedBody    = `[ ! -s "$stublog" ] || { cat "$stublog"; die "$1 asked systemd for`
	cmpMember    = `cmp -s "$f" "/tmp/g13.expect$f" || die "$f did not come back byte-equal to the deb's member"`
)

// kdeCommands is the KDE group's command lines, comments and blank lines
// dropped, as commands() returns them.
func kdeCommands(t *testing.T) string {
	t.Helper()
	return commands(smokeScript(t, kdeScript))
}

// block returns the lines between the first line whose text is open at or
// after the first line containing after ("" to search from the start) and the
// next line whose text is end, indentation aside: the body of one function or
// loop, as the script runs it.
func block(t *testing.T, script, after, open, end string) string {
	t.Helper()
	lines := strings.Split(script, "\n")
	isLine := func(want string) func(string) bool {
		return func(line string) bool { return strings.TrimLeft(line, "\t ") == want }
	}
	from := slices.IndexFunc(lines, func(line string) bool { return after == "" || strings.Contains(line, after) })
	if from < 0 {
		t.Fatalf("%q is not a command line of the KDE group", after)
	}
	i := slices.IndexFunc(lines[from:], isLine(open))
	if i < 0 {
		t.Fatalf("%q is not a line of the KDE group after %q", open, after)
	}
	j := slices.IndexFunc(lines[from+i+1:], isLine(end))
	if j < 0 {
		t.Fatalf("the block opened by %q never ends with a line %q", open, end)
	}
	return strings.Join(lines[from+i+1:from+i+1+j], "\n")
}

// TestSmokeKdePredicateAskedNothing (2.6): asked_nothing is one command, and
// it is the demand itself - the stand-in's log empty, else the calls printed
// and the group dead; and the three helpers are defined once each, so no later
// definition can quiet one.
func TestSmokeKdePredicateAskedNothing(t *testing.T) {
	script := kdeCommands(t)
	body := block(t, script, "", askedHeader, "}")
	if !strings.HasPrefix(body, "\t"+askedBody) || strings.Count(body, "\n") != 0 {
		t.Fatalf("asked_nothing no longer demands an empty log as its one command:\n%s", body)
	}
	for _, once := range []string{"asked_nothing() {", "through_stub() {", "base_intact() {"} {
		if got := strings.Count(script, once); got != 1 {
			t.Fatalf("%s is defined %d times in the KDE group, want once: a second definition would replace the first", once, got)
		}
	}
}

// TestSmokeKdePredicateBaseIntact (2.5): inside base_intact the base is
// demanded installed and configured at the version under test, its binary and
// both units the deb's files, and both binaries answering that version; and a
// loop over both units does two things only - reads a unit's enablement and
// demands it enabled.
func TestSmokeKdePredicateBaseIntact(t *testing.T) {
	body := block(t, kdeCommands(t), "", intactHeader, "}")
	wants(t, "base_intact", body,
		`grep -q "^Status: install ok installed" /tmp/g13.base.s || die "$1: the base's status is not install ok installed"`,
		`grep -qxF "Version: $PKGVER" /tmp/g13.base.s || die "$1: the base is no longer at $PKGVER"`,
		`for member in usr/local/sbin/snitchd usr/lib/systemd/system/snitchd.service usr/lib/systemd/system/snitchd-trial-boot.service; do`,
		`cmp -s "/$member" /tmp/g13.member || die "$1: /$member is not the deb's member"`,
		`[ "$v" = "v$PKGVER" ] || die "$1: the daemon answers $v, expected v$PKGVER"`,
		`[ "$t" = "v$PKGVER" ] || die "$1: the tray binary answers $t, expected v$PKGVER"`)
	loop := block(t, body, "", unitsLoop, "done")
	want := "\t\tst=$(systemctl is-enabled \"$u\" 2>/dev/null)\n\t\t[ \"$st\" = enabled ] || die \"$1: $u is"
	if !strings.HasPrefix(loop, want) || strings.Count(loop, "\n") != 1 {
		t.Fatalf("the loop over both units no longer reads each unit's enablement, demands it enabled and does nothing else:\n%s", loop)
	}
}

// treeModes lists the mode the package's tree gives each file it names by
// path: the install lines' modes and the recipe's chmods.
func treeModes(lines []string) map[string]string {
	modes := map[string]string{}
	for _, line := range lines {
		w := strings.Fields(line)
		switch {
		case len(w) == 5 && w[0] == "install" && w[1] == "-m":
			modes[strings.Trim(w[4], `"`)] = w[2]
		case len(w) == 3 && w[0] == "chmod":
			modes[strings.Trim(w[2], `"`)] = w[1]
		}
	}
	return modes
}

// tableRows lists the payload table's rows as mode and path, inside its
// PAYLOAD heredoc.
func tableRows(t *testing.T, script string) [][2]string {
	t.Helper()
	_, rows, ok := strings.Cut(script, "done <<'PAYLOAD'\n")
	if !ok {
		t.Fatal("the KDE group no longer ends its payload loop with a PAYLOAD heredoc")
	}
	rows, _, ok = strings.Cut(rows, "\nPAYLOAD\n")
	if !ok {
		t.Fatal("the KDE group's PAYLOAD table never ends")
	}
	var table [][2]string
	for _, row := range strings.Split(rows, "\n") {
		mode, path, _ := strings.Cut(row, " ")
		table = append(table, [2]string{mode, path})
	}
	return table
}

// TestSmokeKdePredicateFilesAndModes (2.3): the table loop reads each row's
// owner, mode and bytes - owned 0:0, at the mode the row names, byte-equal to
// the deb's member - and every row's mode is the one the KDE tree gives that
// file, so a wrong mode in the table cannot pass.
func TestSmokeKdePredicateFilesAndModes(t *testing.T) {
	script := kdeCommands(t)
	wants(t, "the payload loop", block(t, script, "", tableLoop, "done <<'PAYLOAD'"),
		`owner=$(stat -c '%u:%g' "/$f")`, `[ "$owner" = "0:0" ] || die "/$f owner is $owner, expected 0:0"`,
		`mode=$(stat -c '%04a' "/$f")`, `[ "$mode" = "$want_mode" ] || die "/$f mode is $mode, expected $want_mode"`,
		`cmp -s "/tmp/g13.expect/$f" "/$f" || die "/$f is not byte-equal to the deb's member"`)
	modes := treeModes(treeScript(t, debRowNamed(t, "snitch-kde")))
	for _, row := range tableRows(t, script) {
		if modes["/pkg/"+row[1]] != row[0] {
			t.Fatalf("the table wants %s at %s, and the KDE tree installs it %s", row[0], row[1], modes["/pkg/"+row[1]])
		}
	}
}

// TestSmokeKdePredicateInstallAgain (2.2): right after the second install a
// loop over both entries compares each with the deb's own member, and that
// comparison is the loop's one command.
func TestSmokeKdePredicateInstallAgain(t *testing.T) {
	script := kdeCommands(t)
	body := block(t, script, installAgain, entriesLoop, "done")
	if body != "\t"+cmpMember {
		t.Fatalf("after the install again, the loop over both entries no longer compares each with the deb's member as its one command:\n%s", body)
	}
	inOrder(t, script, installAgain, `asked_nothing "the install again"`, entriesLoop, cmpMember, `say "installing again:`)
}

// kdeChangers are the package-manager commands that change a package's state,
// each with the verbs that do it.
var kdeChangers = map[string][]string{
	"dpkg":    {"-i", "--install", "-r", "--remove", "-P", "--purge"},
	"apt":     {"install", "reinstall", "remove", "purge"},
	"apt-get": {"install", "reinstall", "remove", "purge"},
}

// isShellSeparator applies to a rune that ends one simple command and starts
// the next, or opens or closes a substitution.
func isShellSeparator(r rune) bool { return strings.ContainsRune("|;&(){}", r) }

// kdeNamed reports whether the words after a command's verb name the KDE
// package, by its name or by the file the driver stages it as.
func kdeNamed(words []string) bool {
	return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(w, "snitch-kde") || strings.HasSuffix(w, "kde.deb") })
}

// changesKdeOutsideStub reports whether a command line changes the KDE package
// outside through_stub: split at every shell separator, such a command begins
// with dpkg or apt itself behind any assignments set in front of it, while a
// command wrapped by through_stub begins with through_stub.
func changesKdeOutsideStub(line string) bool {
	for _, segment := range strings.FieldsFunc(line, isShellSeparator) {
		words := strings.Fields(segment)
		for len(words) > 1 && strings.Contains(words[0], "=") {
			words = words[1:]
		}
		if len(words) > 1 && slices.Contains(kdeChangers[words[0]], words[1]) && kdeNamed(words) {
			return true
		}
	}
	return false
}

// bareKdeCommands returns the command lines that install, reinstall, remove
// or purge the KDE package outside through_stub.
func bareKdeCommands(script string) []string {
	var bare []string
	for _, line := range strings.Split(script, "\n") {
		if changesKdeOutsideStub(line) {
			bare = append(bare, line)
		}
	}
	return bare
}

// TestSmokeKdePredicateOnlyThroughTheStandIn (2.6): the real systemctl is
// named twice in the whole group, at its lookup and at the stand-in's
// hand-over, so no command reaches it past the stand-in's log; and no command
// installs, reinstalls, removes or purges the KDE package outside through_stub.
func TestSmokeKdePredicateOnlyThroughTheStandIn(t *testing.T) {
	script := kdeCommands(t)
	if got := strings.Count(script, "real_systemctl"); got != 2 || !strings.Contains(script, "\nexec \"$real_systemctl\" \"\\$@\"\nSTUB\n") {
		t.Fatalf("the KDE group names the real systemctl %d times, want twice: its lookup and the stand-in's hand-over alone, so nothing else calls it past the log", got)
	}
	if bare := bareKdeCommands(script); len(bare) > 0 {
		t.Fatalf("commands change the KDE package outside through_stub: %q", bare)
	}
}
