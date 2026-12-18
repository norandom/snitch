// release_test.go: the release workflow's publish job (desktop-split 1.5;
// requirement 11.1), pinned as text. A GitHub workflow is not Go this package
// can import, so the tests read .github/workflows/release.yml the way
// smokesplit_test.go reads the smoke scripts: the job's script by its command
// lines (commands), a pinned line as a whole top-level line, and its one list
// of artifacts by its entries. Ten assets reach a release - the two static
// binaries and the three packages, each with its sha256 sidecar - and the list
// names each artifact once: the sidecars are derived from it, never typed.
// Every package of the module's package table (debtable_test.go's readers) is
// in the list, and every directory it names is one the publish job downloads
// a lane into, so an artifact built but not delivered fails here instead of
// stopping its own release. The existence check runs over the derived assets,
// as a top-level command, before the first gh call, and only the publish job
// may write to the repository. A red test here stops a release from
// publishing half of what it built; it never touches a connection.
package lsm

import (
	"slices"
	"strings"
	"testing"
)

const (
	releaseYamlRelPath = "../../.github/workflows/release.yml"

	// Lines of the publish script that must each stand alone at column 0: the
	// version in every package's name, the list opened, the assets emptied,
	// the loop that adds each listed artifact and its sha256 sidecar, and the
	// check that refuses the release while one asset is missing.
	versionLine = `version=${GITHUB_REF_NAME#v}`
	listOpen    = `published=(`
	assetsEmpty = `assets=()`
	deriveLoop  = `for f in "${published[@]}"; do assets+=("$f" "$f.sha256"); done`
	checkLoop   = `for f in "${assets[@]}"; do [ -f "$f" ] || { echo "missing asset: $f" >&2; exit 1; }; done`

	// ghLogic is the whole publish logic after the check, as the ci-debs spec
	// wrote it: an existing release is replaced, otherwise one is created.
	ghLogic = `if gh release view "$TAG" >/dev/null 2>&1; then
  gh release upload "$TAG" "${assets[@]}" --clobber
else
  gh release create "$TAG" "${assets[@]}" --verify-tag --generate-notes
fi`

	// The artifact actions the lanes and the publish job share, and the key
	// of the publish job in the workflow.
	uploadAction   = "actions/upload-artifact@v4"
	downloadAction = "actions/download-artifact@v4"
	publishJobKey  = "  publish:"
)

var (
	// sampleVersion stands in for the tag's version where the workflow spells
	// `${version}`: the throwaway tag the deb lane was proven with.
	sampleVersion = "1.3.0-split"

	// assetsBefore are the six asset names every release before `snitch-kde`
	// carried, byte for byte: consuming repos match them (pins.go's
	// release-asset note).
	assetsBefore = []string{
		"dist/snitchd", "dist/snitchd.sha256",
		"dist/snitch-linux-amd64", "dist/snitch-linux-amd64.sha256",
		"dist-deb/snitch_" + sampleVersion + "_amd64.deb",
		"dist-deb/snitch_" + sampleVersion + "_amd64.deb.sha256",
	}

	// kdeAssets are the KDE package and its sidecar, the seventh and eighth
	// assets of a release: the six before them, then these.
	kdeAssets = []string{
		"dist-deb/snitch-kde_" + sampleVersion + "_all.deb",
		"dist-deb/snitch-kde_" + sampleVersion + "_all.deb.sha256",
	}
)

// publishScript returns the publish job's `run: |` block, dedented as the
// runner hands it to the shell: a line pinned whole stands at column 0, a
// top-level command.
func publishScript(t *testing.T) string {
	t.Helper()
	job := jobLines(strings.Split(repoText(t, releaseYamlRelPath), "\n"), publishJobKey)
	i := slices.IndexFunc(job, func(line string) bool { return strings.TrimSpace(line) == "run: |" })
	if len(job) == 0 || i < 0 {
		t.Fatal("the publish job has no `run: |` script; this test reads it as text")
	}
	return literalBlock(job[i+1:])
}

// jobLines returns the lines of the job keyed by key in a workflow: from the
// key to the next line at its indentation, or the end of the file.
func jobLines(lines []string, key string) []string {
	i := slices.Index(lines, key)
	if i < 0 {
		return nil
	}
	for j := i + 1; j < len(lines); j++ {
		if outside(lines[j], indented(key)) {
			return lines[i+1 : j]
		}
	}
	return lines[i+1:]
}

// literalBlock dedents the lines of a YAML literal block by the indentation
// of its first line, up to the first line indented less (the block's end).
func literalBlock(lines []string) string {
	depth := indented(lines[0]) - 1
	var block []string
	for _, line := range lines {
		if outside(line, depth) {
			break
		}
		block = append(block, strings.TrimPrefix(line, strings.Repeat(" ", depth+1)))
	}
	return strings.Join(block, "\n")
}

// indented returns how many spaces line starts with.
func indented(line string) int {
	return len(line) - len(strings.TrimLeft(line, " "))
}

// outside tells whether a line ends a block indented deeper than depth: not
// blank and indented no deeper than depth.
func outside(line string, depth int) bool {
	return strings.TrimSpace(line) != "" && indented(line) <= depth
}

// shellArray returns the words of the array assignment `name=(` ... `)` in
// script, in order and unquoted: the list as the shell reads it, comments and
// blank lines left out.
func shellArray(t *testing.T, script, name string) []string {
	t.Helper()
	lines := strings.Split(commands(script), "\n")
	i := slices.Index(lines, name+"=(")
	if i < 0 {
		t.Fatalf("the publish script has no `%s=(` list: its assets are not derived from one list of artifacts", name)
	}
	var words []string
	for _, line := range lines[i+1:] {
		if line == ")" {
			return words
		}
		words = append(words, strings.Trim(strings.TrimSpace(line), `"`))
	}
	t.Fatalf("the %s=( list never closes", name)
	return nil
}

// withSidecars expands a list the way deriveLoop does: each artifact, then
// its sha256 sidecar, with the tag's version in place of the workflow's.
func withSidecars(list []string) []string {
	var assets []string
	for _, f := range list {
		f = strings.ReplaceAll(f, "${version}", sampleVersion)
		assets = append(assets, f, f+".sha256")
	}
	return assets
}

// wholeLine fails unless each exact text is a whole line of the script at
// column 0: a comment runs nothing, and a line inside a function or a
// subshell ends inside, so only a top-level command satisfies it.
func wholeLine(t *testing.T, script string, exact ...string) {
	t.Helper()
	for _, line := range exact {
		if !slices.Contains(strings.Split(script, "\n"), line) {
			t.Fatalf("%q is not a top-level line of the publish script: commented out, wrapped or changed", line)
		}
	}
}

// artifactSteps returns the name and path of every step in lines that uses
// the action: what a lane uploads, or what the publish job downloads.
func artifactSteps(lines []string, action string) [][2]string {
	var steps [][2]string
	var step [2]string
	inside := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "- "):
			if inside {
				steps = append(steps, step)
			}
			inside, step = trimmed == "- uses: "+action, [2]string{}
		case inside && strings.HasPrefix(trimmed, "name: "):
			step[0] = strings.TrimPrefix(trimmed, "name: ")
		case inside && strings.HasPrefix(trimmed, "path: "):
			step[1] = strings.TrimPrefix(trimmed, "path: ")
		}
	}
	if inside {
		steps = append(steps, step)
	}
	return steps
}

// TestPublishDerivesTheAssetsFromOneList (11.1): the list names the two
// binaries and the three packages, the loop derives each asset and its sidecar
// from it, and the ten assets are these, in this order: the six earlier
// ones unchanged, both front ends and their sidecars beside them.
func TestPublishDerivesTheAssetsFromOneList(t *testing.T) {
	script := publishScript(t)
	got := withSidecars(shellArray(t, script, "published"))
	want := slices.Concat(assetsBefore, kdeAssets, []string{
		"dist-deb/snitch-hyprland_" + sampleVersion + "_all.deb",
		"dist-deb/snitch-hyprland_" + sampleVersion + "_all.deb.sha256",
	})
	if !slices.Equal(got, want) {
		t.Fatalf("the release would publish\n  %s\n  want\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	wholeLine(t, script, versionLine, assetsEmpty, deriveLoop)
}

// TestPublishListsEveryPackageOfTheTable (11.1): the deb lane answers every
// package of the module's package table, and the publish list names each by
// the file name the table's rule composes, `<name>_<version>_<arch>.deb`: a
// package added to the table and not to the list fails here, before a
// release could go out without it.
func TestPublishListsEveryPackageOfTheTable(t *testing.T) {
	list := shellArray(t, publishScript(t), "published")
	for _, row := range debTable(t) {
		file := "dist-deb/" + row.name + "_${version}_" + row.arch + ".deb"
		if !slices.Contains(list, file) {
			t.Fatalf("the package table builds %s (%s) and the release would not publish it: %q is missing from the publish list", row.name, row.arch, file)
		}
	}
}

// TestPublishChecksEveryAssetBeforeAnyGhCall (11.1; ci-debs 6.3): the check
// follows the list and its derivation, runs over the derived assets as a
// whole top-level line, no gh stands before it, and what follows is exactly
// the ci-debs publish logic, handing gh the derived assets in both branches.
func TestPublishChecksEveryAssetBeforeAnyGhCall(t *testing.T) {
	script := publishScript(t)
	wholeLine(t, script, `set -euo pipefail`, checkLoop)
	run := commands(script)
	inOrder(t, run, versionLine, listOpen, assetsEmpty, deriveLoop, checkLoop, ghLogic)
	if first := strings.Index(run, "gh "); first != strings.Index(run, `gh release view`) {
		t.Fatalf("a gh call stands before the publish logic (offset %d): the check must refuse a release first", first)
	}
	if !strings.HasSuffix(run, ghLogic) {
		t.Fatal("the publish script does something after the publish logic")
	}
	if n := strings.Count(run, "gh "); n != 3 {
		t.Fatalf("the publish script spells gh %d times, want the view, the upload and the create", n)
	}
}

// TestPublishIsTheOnlyWriter: `contents: write` is granted inside the publish
// job, once, and nowhere else in the workflow; the workflow's own permission,
// which both lanes inherit, reads only.
func TestPublishIsTheOnlyWriter(t *testing.T) {
	lines := strings.Split(repoText(t, releaseYamlRelPath), "\n")
	publish := jobLines(lines, publishJobKey)
	if len(publish) == 0 {
		t.Fatal("release.yml has no `publish:` job")
	}
	granted := countLine(lines, "contents: write") - countLine(publish, "contents: write")
	if granted != 0 {
		t.Fatalf("the workflow grants `contents: write` %d times outside the publish job: only the publish job may write to the repository", granted)
	}
	if n := countLine(publish, "contents: write"); n != 1 {
		t.Fatalf("the publish job grants `contents: write` %d times, want once", n)
	}
	if jobs := slices.Index(lines, "jobs:"); jobs < 0 || !slices.Contains(lines[:jobs], "  contents: read") {
		t.Fatal("the workflow's default permission is not `contents: read`")
	}
}

// countLine returns how many lines of lines are text, once trimmed.
func countLine(lines []string, text string) int {
	n := 0
	for _, line := range lines {
		if strings.TrimSpace(line) == text {
			n++
		}
	}
	return n
}

// TestPublishDownloadsWhatItLists: the publish job downloads each lane under
// the name and into the directory the lane uploaded it to, and every
// directory the list names is one of them: each listed artifact has a lane
// that delivers it to the check.
func TestPublishDownloadsWhatItLists(t *testing.T) {
	lines := strings.Split(repoText(t, releaseYamlRelPath), "\n")
	uploads := artifactSteps(lines, uploadAction)
	downloads := artifactSteps(jobLines(lines, publishJobKey), downloadAction)
	if len(uploads) == 0 || !slices.Equal(uploads, downloads) {
		t.Fatalf("the lanes upload %v and the publish job downloads %v", uploads, downloads)
	}
	for _, artifact := range shellArray(t, publishScript(t), "published") {
		dir, _, _ := strings.Cut(artifact, "/")
		if !slices.ContainsFunc(downloads, func(step [2]string) bool { return step[1] == dir }) {
			t.Fatalf("the publish list names %q and no lane is downloaded into %s/", artifact, dir)
		}
	}
}
