// deb_test.go: the headless base package, pinned over its inputs as text
// (desktop-split 1.1; requirements 1.1, 1.2, 1.5). The deb is assembled by the
// pipeline module from packaging/ and from two scripts in .dagger/, which this
// package cannot import, so these tests read those files the way cmd/snitch's
// pins read sources: the control metadata, the tree script and the payload
// table of the fresh-install smoke must agree that nothing of a desktop ships
// in `snitch`. The desktop parts are snitch-kde's. A red test here stops a
// package from being built wrong; it never touches a connection.
package lsm

import (
	"os"
	"slices"
	"strings"
	"testing"
)

const (
	controlRelPath = "../../packaging/control"
	debGoRelPath   = "../../.dagger/deb.go"
	smokeGoRelPath = "../../.dagger/smoke.go"
	// changelogRelPath is the one payload file the tree script generates
	// instead of installing it, so no install line names it.
	changelogRelPath = "usr/share/doc/snitch/changelog.Debian.gz"
)

// repoText reads a repository file the package ships or is built from. The
// path is relative to this package's directory, where go test runs.
func repoText(t *testing.T, relPath string) string {
	t.Helper()
	raw, err := os.ReadFile(relPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// rawConst returns the body of the raw string constant `name` in a Go source
// file, so a pipeline script is read as the text it is.
func rawConst(t *testing.T, src, name string) string {
	t.Helper()
	_, body, ok := strings.Cut(src, "const "+name+" = `")
	if !ok {
		t.Fatalf("%s is not a raw string constant any more; this test reads it as text", name)
	}
	value, _, ok := strings.Cut(body, "`")
	if !ok {
		t.Fatalf("the raw string constant %s never ends", name)
	}
	return value
}

// controlLines returns the lines of a Debian control file and refuses what
// dpkg would not read: trailing whitespace, a file without exactly one final
// newline, or a line that is neither `Field: value` at column one nor a
// long-description line indented by exactly one space.
func controlLines(t *testing.T, text string) []string {
	t.Helper()
	if !strings.HasSuffix(text, "\n") || strings.HasSuffix(text, "\n\n") {
		t.Fatalf("control must end with a single newline: %q", text)
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	for i, line := range lines {
		switch {
		case strings.TrimRight(line, " \t") != line:
			t.Fatalf("control line %d ends in whitespace: %q", i+1, line)
		case isFieldLine(line), isContinuationLine(line):
		default:
			t.Fatalf("control line %d is neither a field nor indented by one space: %q", i+1, line)
		}
	}
	return lines
}

func isFieldLine(line string) bool {
	name, _, ok := strings.Cut(line, ": ")
	return ok && name != "" && !strings.ContainsAny(name, " \t")
}

func isContinuationLine(line string) bool {
	return strings.HasPrefix(line, " ") && len(line) > 1 && line[1] != ' ' && line[1] != '\t'
}

// controlFields splits the control file into field name and value; each
// long-description line is appended to the field above it.
func controlFields(t *testing.T, text string) map[string]string {
	t.Helper()
	fields := map[string]string{}
	last := ""
	for i, line := range controlLines(t, text) {
		if !isFieldLine(line) {
			if last == "" {
				t.Fatalf("control line %d continues no field: %q", i+1, line)
			}
			fields[last] += "\n" + line[1:]
			continue
		}
		name, value, _ := strings.Cut(line, ": ")
		fields[name] = value
		last = name
	}
	return fields
}

// treeRootLines are the tree script's command lines that may name the bare
// root /pkg, pinned word for word; both leave the tree's contents alone (cd
// changes the directory, the find stamps mtimes). Any other line that names
// the root fails baseTreeScript.
var treeRootLines = []string{
	"cd /pkg",
	`find /pkg -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +`,
}

// baseTreeScript reads the base package's tree script, fails the test on the
// bare root /pkg outside treeRootLines (`cp -a /src/desktop/. /pkg` and
// `tar -C /pkg -xf` write paths no /pkg/... scan sees), and returns the
// script's command lines, comments and blank lines dropped.
func baseTreeScript(t *testing.T) []string {
	t.Helper()
	script := rawConst(t, repoText(t, debGoRelPath), "debTreeScript")
	var lines []string
	for _, line := range strings.Split(script, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !slices.Contains(treeRootLines, line) && slices.ContainsFunc(rootWords(line), isBareRoot) {
			t.Fatalf("the tree script names the bare root /pkg on a line that may write into it: %q", line)
		}
		lines = append(lines, line)
	}
	return lines
}

// rootWords returns the words of one command line that start with the tree
// root /pkg, quotes removed: where the line addresses the tree.
func rootWords(line string) []string {
	var words []string
	for _, word := range strings.Fields(line) {
		if word = strings.Trim(word, `"'`); strings.HasPrefix(word, "/pkg") {
			words = append(words, word)
		}
	}
	return words
}

// isBareRoot applies to a word of rootWords: the root with no path under it.
func isBareRoot(word string) bool { return !strings.HasPrefix(word, "/pkg/") }

// treePaths lists the /pkg/... words of the tree script's command lines as
// paths relative to the tree, directories and DEBIAN members included. Only
// absolute paths are seen: what the script writes through a relative path
// after `cd /pkg` is not listed.
func treePaths(lines []string) []string {
	var paths []string
	for _, line := range lines {
		for _, word := range rootWords(line) {
			if path, ok := strings.CutPrefix(word, "/pkg/"); ok {
				paths = append(paths, path)
			}
		}
	}
	return paths
}

// treePayload lists the files the tree script installs outside DEBIAN (the
// repository's own files and the proof's binaries) plus the changelog it
// generates: the payload as the smoke's table sees it.
func treePayload(t *testing.T, lines []string) []string {
	t.Helper()
	var files []string
	for _, line := range lines {
		if !strings.HasPrefix(line, "install -m ") {
			continue
		}
		words := strings.Fields(line)
		dest := words[len(words)-1]
		if !strings.HasPrefix(dest, "/pkg/DEBIAN/") {
			files = append(files, strings.TrimPrefix(dest, "/pkg/"))
		}
	}
	if len(files) == 0 {
		t.Fatal("the tree script installs no file: the scan read nothing")
	}
	return append(files, changelogRelPath)
}

// freshInstallTable lists the paths of the payload table the fresh-install
// smoke walks: one `mode path` line each, inside its PAYLOAD heredoc.
func freshInstallTable(t *testing.T, script string) []string {
	t.Helper()
	_, body, ok := strings.Cut(script, "done <<'PAYLOAD'\n")
	if !ok {
		t.Fatal("the fresh-install smoke no longer walks a PAYLOAD table; this test reads it as text")
	}
	table, _, ok := strings.Cut(body, "\nPAYLOAD\n")
	if !ok {
		t.Fatal("the fresh-install smoke's PAYLOAD table never ends")
	}
	var paths []string
	for _, line := range strings.Split(table, "\n") {
		_, path, _ := strings.Cut(line, " ")
		paths = append(paths, path)
	}
	if len(paths) == 0 {
		t.Fatal("the fresh-install smoke's payload table is empty: the scan read nothing")
	}
	return paths
}

// assertNoDesktopPath fails naming the first path that is a desktop file: a
// launcher or autostart entry lives under /usr/share/applications or /etc/xdg,
// and the desktop entry format is how both are written.
func assertNoDesktopPath(t *testing.T, where string, paths []string) {
	t.Helper()
	for _, path := range paths {
		if strings.HasPrefix(path, "etc/xdg/") || strings.HasPrefix(path, "usr/share/applications/") ||
			strings.HasSuffix(path, ".desktop") {
			t.Fatalf("%s ships %s: the base package holds nothing of a desktop", where, path)
		}
	}
}

// TestDebControlRelationsAreHeadless (1.2): the base package declares no
// dependency, recommends bpftool alone (the kill switch from a root console)
// and suggests nothing, so an install with recommended packages pulls in no
// session bus or desktop. Those relations are snitch-kde's.
func TestDebControlRelationsAreHeadless(t *testing.T) {
	fields := controlFields(t, repoText(t, controlRelPath))
	for _, field := range []string{"Depends", "Pre-Depends", "Suggests"} {
		if value, ok := fields[field]; ok {
			t.Fatalf("%s: %q: the base package must declare no %s", field, value, field)
		}
	}
	if got := fields["Recommends"]; got != "bpftool" {
		t.Fatalf("Recommends: %q, want bpftool alone", got)
	}
}

// TestDebControlDescribesTheHeadlessBase: the description says what the
// package is, a headless backend with a terminal client, and names no part of
// the desktop the single package used to ship.
func TestDebControlDescribesTheHeadlessBase(t *testing.T) {
	desc := strings.ToLower(controlFields(t, repoText(t, controlRelPath))["Description"])
	for _, want := range []string{"headless", "terminal"} {
		if !strings.Contains(desc, want) {
			t.Fatalf("the description lacks %q: %q", want, desc)
		}
	}
	for _, gone := range []string{"tray", "desktop entry", "autostart", "xdg", "d-bus", "plasma", "breeze"} {
		if strings.Contains(desc, gone) {
			t.Fatalf("the description still speaks of %q: %q", gone, desc)
		}
	}
}

// TestDebBaseTreeHasNoDesktopFile (1.1): every /pkg/... path the tree script
// names lies outside /etc/xdg and /usr/share/applications and is no .desktop
// file, and the bare root /pkg is named only by the two lines that write
// nothing into it, so the base package ships no launcher, autostart entry or
// other session file. The payload it must keep is required as well: a scan
// that read nothing would pass the first check for the wrong reason.
func TestDebBaseTreeHasNoDesktopFile(t *testing.T) {
	paths := treePaths(baseTreeScript(t))
	for _, want := range []string{"usr/local/sbin/snitchd", "usr/bin/snitch", "etc/snitch/rules.toml"} {
		if !slices.Contains(paths, want) {
			t.Fatalf("the tree script no longer names /pkg/%s: it read %q", want, paths)
		}
	}
	assertNoDesktopPath(t, "the tree script", paths)
}

// TestDebFreshInstallTableFollowsTheTree: the fresh-install smoke compares
// every line of its payload table with the deb's member, so the table is
// exactly the payload the tree installs, and like the tree it names nothing
// of a desktop.
func TestDebFreshInstallTableFollowsTheTree(t *testing.T) {
	tree := treePayload(t, baseTreeScript(t))
	table := freshInstallTable(t, rawConst(t, repoText(t, smokeGoRelPath), "smokeFreshInstallScript"))
	assertNoDesktopPath(t, "the fresh-install smoke's payload table", table)
	slices.Sort(tree)
	slices.Sort(table)
	if !slices.Equal(tree, table) {
		t.Fatalf("the payload table and the tree disagree:\n tree:  %q\n table: %q", tree, table)
	}
}

// TestDebFreshInstallCountIsDerived: the group's closing line reports how
// many payload files it checked, counted off the table as the loop runs, so
// the number cannot drift from the table as a hand-written one did.
func TestDebFreshInstallCountIsDerived(t *testing.T) {
	script := rawConst(t, repoText(t, smokeGoRelPath), "smokeFreshInstallScript")
	const reset, step = "checked=0\nwhile read -r want_mode f; do\n", "\tchecked=$((checked + 1))\ndone <<'PAYLOAD'\n"
	const closing = `say "Status 'install ok installed', version $PKGVER; all $checked payload files`
	if !strings.Contains(script, reset) || !strings.Contains(script, step) || !strings.Contains(script, closing) {
		t.Fatal("the fresh-install smoke no longer counts its payload rows: `checked` is reset before the loop, raised as each row's last step and reported by the closing line, never a number written by hand")
	}
}
