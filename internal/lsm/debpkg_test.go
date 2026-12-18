// debpkg_test.go: the package table and the recipe every package shares,
// pinned over their inputs (desktop-split 1.2; requirements 1.6, 2.1, 11.1,
// 11.4). One function builds every package from one table, so what every
// package shares - the strict opening, the recipe, the epoch, the dpkg-deb
// flags - is written once in .dagger/deb.go, and these tests read those texts
// with the readers of debtable_test.go and debtree_test.go. The recipe's own
// sed is run on copies of the committed control files, because dpkg-deb
// expands no variable and that substitution is what makes a front end depend
// on the base at the same literal version. A red test here stops a package
// from being built wrong; it never touches a connection.
package lsm

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// controlInstalledFrom returns the repository path of the control file the
// package's tree installs as DEBIAN/control.
func controlInstalledFrom(t *testing.T, row debRow) string {
	t.Helper()
	return "../.." + strings.TrimPrefix(installWords(t, row, "/pkg/DEBIAN/control")[3], "/src")
}

// TestDebTableBuildsTheBaseThenKDE (11.1): increment 1 builds two packages,
// the base first, because the front end depends on it. Each row's name and
// architecture are what the control file its payload installs declares, and
// its payload and notes name constants this package can read: a row that
// pointed at nothing would build nothing.
func TestDebTableBuildsTheBaseThenKDE(t *testing.T) {
	src := repoText(t, debGoRelPath)
	var names []string
	for _, row := range debTable(t) {
		names = append(names, row.name)
		rawConst(t, src, row.payload)
		rawConst(t, src, row.notes)
		fields := controlFields(t, repoText(t, controlInstalledFrom(t, row)))
		if fields["Package"] != row.name || fields["Architecture"] != row.arch {
			t.Fatalf("the row %s (%s) disagrees with the control file its tree installs: Package %q, Architecture %q",
				row.name, row.arch, fields["Package"], fields["Architecture"])
		}
	}
	if got := strings.Join(names, " "); got != "snitch snitch-kde snitch-hyprland" {
		t.Fatalf("the package table builds %q, want \"snitch snitch-kde snitch-hyprland\": the base and both front ends", got)
	}
}

// TestDebFileNameIsNameVersionArch: each package's deb is named the way dpkg
// and apt read a version and an architecture from a file name,
// `<name>_<version>_<arch>.deb`, so the KDE package is snitch-kde_<version>_all.deb.
func TestDebFileNameIsNameVersionArch(t *testing.T) {
	if !codeLineIs(t, `return p.name + "_" + version + "_" + p.arch + ".deb"`) {
		t.Fatal("debPackage.file no longer names the deb <name>_<version>_<arch>.deb")
	}
}

// recipeCommand returns one command of the shared recipe: the line that
// starts with first and the lines that continue it.
func recipeCommand(t *testing.T, first string) string {
	t.Helper()
	lines := recipeLines(t)
	start := slices.Index(lines, first)
	if start < 0 {
		t.Fatalf("the recipe no longer runs the line %q", first)
	}
	end := start
	for end < len(lines)-1 && strings.HasSuffix(lines[end], " \\") {
		end++
	}
	return strings.Join(lines[start:end+1], "\n")
}

// runOnCopy runs a recipe command on a copy of a control file in a temporary
// tree, the command's DEBIAN/control being the copy's path and the values
// riding the environment as they do in the container. It returns the copy.
func runOnCopy(t *testing.T, command, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "control")
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", strings.ReplaceAll(command, "/pkg/DEBIAN/control", path))
	cmd.Env = append(os.Environ(), "DEB_VERSION=1.3.0", "KIB=4")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the recipe's command failed on a copy of the control file: %v\n%s\n%s", err, command, out)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(after)
}

// TestDebRecipeInjectsTheVersionIntoDepends (1.6, 2.1): the recipe's own
// sed, run on a copy of the committed control file with DEB_VERSION=1.3.0,
// writes that version into Version and into the base's version inside
// Depends, and the computed size into Installed-Size; the base, which
// declares no Depends, stays without one. dpkg-deb expands no variable, so
// this substitution is the only way the KDE package can depend on the base at
// the same literal version.
func TestDebRecipeInjectsTheVersionIntoDepends(t *testing.T) {
	sed := recipeCommand(t, `sed -i \`)
	kde := controlFields(t, runOnCopy(t, sed, repoText(t, kdeControlRelPath)))
	for field, want := range map[string]string{"Version": "1.3.0", "Installed-Size": "4", "Depends": "snitch (= 1.3.0)"} {
		if got := kde[field]; got != want {
			t.Fatalf("after the recipe, snitch-kde's %s is %q, want %q", field, got, want)
		}
	}
	base := controlFields(t, runOnCopy(t, sed, repoText(t, controlRelPath)))
	if base["Version"] != "1.3.0" || base["Installed-Size"] != "4" {
		t.Fatalf("after the recipe, the base's Version and Installed-Size are %q and %q", base["Version"], base["Installed-Size"])
	}
	if depends, ok := base["Depends"]; ok {
		t.Fatalf("the recipe wrote a Depends into the base: %q", depends)
	}
}

// TestDebPackagesShareEpochRecipeAndBuildFlags (11.4): reproducibility is a
// property of what is written once. The commit time is read once and set once
// as SOURCE_DATE_EPOCH on the state every package builds from, the version
// rides it once, the sample check gates that state once, one loop builds
// every row, each row's name and changelog entry reach its tree once, and
// dpkg-deb is called from one line with one flag set; the strict opening and
// the recipe are one text each, and debTree composes exactly those and the
// payload, nothing more. No package has a property of its own that could
// make its bytes differ from a rebuild's, or from the other's recipe.
func TestDebPackagesShareEpochRecipeAndBuildFlags(t *testing.T) {
	for text, want := range map[string]int{
		`WithEnvVariable("SOURCE_DATE_EPOCH",`:                      1,
		`WithEnvVariable("DEB_VERSION",`:                            1,
		`WithEnvVariable("DEB_PACKAGE", pkg.name)`:                  1,
		`WithEnvVariable("DEB_CHANGELOG", pkg.notes)`:               1,
		`"--pretty=%ct"`:                                            1,
		`"/dist/snitchd", "check", "-rules", "examples/rules.toml"`: 1,
		`"--root-owner-group",`:                                     1,
		`"--uniform-compression",`:                                  1,
		`"-Znone",`:                                                 1,
		`range debPackages`:                                         1,
	} {
		if got := codeHas(t, text); got != want {
			t.Fatalf("%d times in the Go code: %s, want %d: a property of every package is written once", got, text, want)
		}
	}
	if !codeLineIs(t, "return debTreeOpen + pkg.payload + debTreeScript") {
		t.Fatal("debTree no longer composes exactly the strict opening, the package's payload and the shared recipe")
	}
}

// TestDebBuildAndSidecarAreWrittenOnce (11.1, 11.4): every package's deb is
// built by the one dpkg-deb call and named by its row's file(), and its
// sidecar is written by the one script, in the bare-filename form
// `sha256sum -c` reads: never a name with a directory in it.
func TestDebBuildAndSidecarAreWrittenOnce(t *testing.T) {
	for _, line := range []string{
		`"dpkg-deb", "--root-owner-group", "--uniform-compression",`,
		`"-Znone", "--build", "/pkg", "/out/" + file,`,
	} {
		if !codeLineIs(t, line) {
			t.Fatalf("debPack no longer runs the line %q", line)
		}
	}
	if got := codeHas(t, "pkg.file("); got != 2 {
		t.Fatalf("pkg.file( is used %d times, want twice: debPack builds by the name, Deb collects by it", got)
	}
	const want = `cd /out && sha256sum "$DEBFILE" > "$DEBFILE.sha256"`
	if got := rawConst(t, repoText(t, debGoRelPath), "debSidecarScript"); got != want {
		t.Fatalf("debSidecarScript = %q, want %q", got, want)
	}
}

// debRecipeCommands is every command line of the shared recipe, in order and
// comments dropped - the form recipeLines returns. Each line is one of the
// reproducibility properties (7.2): the package's own documentation directory
// and the license with explicit modes, the changelog dated in the C locale
// and compressed with no stored name or time, the size in content bytes, the
// three control substitutions, md5sums in the C locale's order, and the final
// touch that sets every mtime to the epoch.
const debRecipeCommands = `install -d -m 0755 "/pkg/usr/share/doc/$DEB_PACKAGE"
install -m 0644 /src/LICENSE "/pkg/usr/share/doc/$DEB_PACKAGE/copyright"
{
	printf '%s (%s) unstable; urgency=medium\n\n' "$DEB_PACKAGE" "$DEB_VERSION"
	printf '%s\n' "$DEB_CHANGELOG"
	printf '\n -- %s  %s\n' 'Marius Ciepluch <wishinet@gmail.com>' "$(LC_ALL=C date -u -R -d "@$SOURCE_DATE_EPOCH")"
} > "/pkg/usr/share/doc/$DEB_PACKAGE/changelog.Debian"
gzip -9n -c "/pkg/usr/share/doc/$DEB_PACKAGE/changelog.Debian" > "/pkg/usr/share/doc/$DEB_PACKAGE/changelog.Debian.gz"
rm "/pkg/usr/share/doc/$DEB_PACKAGE/changelog.Debian"
chmod 0644 "/pkg/usr/share/doc/$DEB_PACKAGE/changelog.Debian.gz"
cd /pkg
KIB=$(find . -path ./DEBIAN -prune -o -type f -printf '%s\n' | awk '{s+=$1} END {printf "%d", (s+1023)/1024}')
sed -i \
	-e "s|^Version:.*|Version: $DEB_VERSION|" \
	-e "s|^Installed-Size:.*|Installed-Size: $KIB|" \
	-e "/^Depends:/ s|(injected by the deb assembly)|$DEB_VERSION|" \
	/pkg/DEBIAN/control
chmod 0644 /pkg/DEBIAN/control
find . -path ./DEBIAN -prune -o -type f -printf '%P\0' | LC_ALL=C sort -z | xargs -0 md5sum > DEBIAN/md5sums
chmod 0644 DEBIAN/md5sums
find /pkg -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
`

// TestDebRecipeCommands (11.4): the recipe every tree ends with runs exactly
// these commands, word for word - a rebuild is byte-identical only while each
// of these lines stays as it is.
func TestDebRecipeCommands(t *testing.T) {
	got := recipeLines(t)
	want := strings.Split(strings.TrimSuffix(debRecipeCommands, "\n"), "\n")
	if !slices.Equal(got, want) {
		t.Fatalf("the shared recipe changed:\n got:  %q\n want: %q", got, want)
	}
}

// TestDebVersionGuardIsKept: the package version is the tag without its
// leading v, and a tag outside Debian's closed version charset is refused
// before any work runs: the version lands in control fields (a front end's
// Depends included), file names, the changelog and the sed replacements.
func TestDebVersionGuardIsKept(t *testing.T) {
	for _, line := range []string{
		`pkgVersion := strings.TrimPrefix(version, "v")`,
		`if pkgVersion == "" || strings.IndexFunc(pkgVersion, badDebVersionChar) >= 0 {`,
	} {
		if !codeLineIs(t, line) {
			t.Fatalf("debVersion no longer runs the line %q", line)
		}
	}
}

// TestDebTreeOpensStrict: every tree starts with the strict shell - the first
// failed command stops the script, or a half-assembled tree would be packed -
// and under umask 022, so nothing a redirection creates is writable by group
// or other.
func TestDebTreeOpensStrict(t *testing.T) {
	const want = "set -e\numask 022\n\n"
	if got := rawConst(t, repoText(t, debGoRelPath), "debTreeOpen"); got != want {
		t.Fatalf("debTreeOpen = %q, want %q", got, want)
	}
}
