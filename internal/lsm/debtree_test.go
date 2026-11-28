// debtree_test.go: the readers for the tree scripts in .dagger/deb.go. The
// deb is assembled by the pipeline module, which this package cannot import,
// so the tests read that source the way cmd/snitch's pins read theirs: the
// payloads and the shared recipe as the raw string constants they are. A tree
// a test talks about is what these readers return: the package's payload, then
// the recipe every package shares, in the order debTree runs them, with the
// row's name where the container expands DEB_PACKAGE. The readers refuse what
// would hide a file from them, so a scan that passes saw the whole tree. A red
// test here stops a package from being built wrong; it never touches a
// connection.
package lsm

import (
	"slices"
	"strings"
	"testing"
)

// treeRootLines are the tree scripts' command lines that may name the bare
// root /pkg, pinned word for word; both leave the tree's contents alone (cd
// changes the directory, the find stamps mtimes). Any other line that names
// the root fails commandLines.
var treeRootLines = []string{
	"cd /pkg",
	`find /pkg -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +`,
}

// commandLines drops a script's comments and blank lines and refuses the two
// writes that would hide a path from the scans: a command that addresses the
// bare root /pkg outside treeRootLines (`cp -a /src/desktop/. /pkg`, `tar -C
// /pkg -xf`), and a copy of a directory's contents into a tree directory
// (`cp -a /src/desktop/. /pkg/etc`), whose files no install line names.
func commandLines(t *testing.T, text string) []string {
	t.Helper()
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !slices.Contains(treeRootLines, line) && slices.ContainsFunc(rootWords(line), isBareRoot) {
			t.Fatalf("the tree script names the bare root /pkg on a line that may write into it: %q", line)
		}
		if slices.ContainsFunc(strings.Fields(line), isDirContents) {
			t.Fatalf("the tree script copies a directory's contents, so no install line names its files: %q", line)
		}
		lines = append(lines, line)
	}
	return lines
}

// isDirContents applies to a word of a command line: a directory named by
// its contents (`/src/desktop/.`), which a copy would expand into files.
func isDirContents(word string) bool {
	return strings.HasSuffix(strings.Trim(word, `"'`), "/.")
}

// payloadLines reads a package's payload, the script that installs its own
// files: every line is an install (a directory with -d, a file with its
// mode) or continues the one above, and none uses a wildcard. Anything else
// - a copy, a glob, a generated file - would put a file into the tree that
// no install line names, so the reader refuses it.
func payloadLines(t *testing.T, row debRow) []string {
	t.Helper()
	text := strings.ReplaceAll(rawConst(t, repoText(t, debGoRelPath), row.payload), "$DEB_PACKAGE", row.name)
	lines := commandLines(t, text)
	for i, line := range lines {
		continued := i > 0 && strings.HasSuffix(lines[i-1], " \\")
		oneInstall := strings.HasPrefix(line, "install -d -m ") || strings.HasPrefix(line, "install -m ")
		if !continued && !(oneInstall && !strings.ContainsAny(line, "*?")) {
			t.Fatalf("%s's payload does not only install its files one by one: %q", row.name, line)
		}
	}
	return lines
}

// recipeLines reads the recipe every package's tree ends with (debTreeScript).
func recipeLines(t *testing.T) []string {
	t.Helper()
	return commandLines(t, rawConst(t, repoText(t, debGoRelPath), "debTreeScript"))
}

// treeScript reads one package's tree script as debTree composes and runs
// it: the package's payload, then the shared recipe, with the row's name
// where the container expands DEB_PACKAGE.
func treeScript(t *testing.T, row debRow) []string {
	t.Helper()
	recipe := strings.ReplaceAll(rawConst(t, repoText(t, debGoRelPath), "debTreeScript"), "$DEB_PACKAGE", row.name)
	return append(slices.Clone(payloadLines(t, row)), commandLines(t, recipe)...)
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

// lastWord is the last word of a command line, quotes removed: where an
// install, a copy or a redirect puts its result.
func lastWord(line string) string {
	words := strings.Fields(line)
	return strings.Trim(words[len(words)-1], `"`)
}

// installWords returns the words of the line that installs a file at the
// /pkg/... path dest: install, -m, the mode, the source, the destination.
func installWords(t *testing.T, row debRow, dest string) []string {
	t.Helper()
	for _, line := range treeScript(t, row) {
		words := strings.Fields(line)
		if len(words) == 5 && words[0] == "install" && words[4] == dest {
			return words
		}
	}
	t.Fatalf("%s's tree installs nothing at %s", row.name, dest)
	return nil
}

// treePayload lists the files the tree installs outside DEBIAN (the
// repository's own files and the proof's binaries) plus the changelog it
// generates: the payload as the smoke's table sees it.
func treePayload(t *testing.T, row debRow) []string {
	t.Helper()
	var files []string
	for _, line := range treeScript(t, row) {
		if !strings.HasPrefix(line, "install -m ") {
			continue
		}
		if dest := lastWord(line); !strings.HasPrefix(dest, "/pkg/DEBIAN/") {
			files = append(files, strings.TrimPrefix(dest, "/pkg/"))
		}
	}
	if len(files) == 0 {
		t.Fatal("the tree script installs no file: the scan read nothing")
	}
	return append(files, generatedChangelog(t, row))
}

// generatedChangelog is the path of the changelog the recipe compresses into
// the package's documentation directory: the one payload file no install
// line names.
func generatedChangelog(t *testing.T, row debRow) string {
	t.Helper()
	for _, line := range treeScript(t, row) {
		if strings.HasPrefix(line, "gzip ") {
			return strings.TrimPrefix(lastWord(line), "/pkg/")
		}
	}
	t.Fatalf("%s's tree generates no changelog", row.name)
	return ""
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
