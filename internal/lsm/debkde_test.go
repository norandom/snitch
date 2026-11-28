// debkde_test.go: the KDE package, pinned over its inputs (desktop-split 1.2;
// requirements 2.1, 2.3, 2.6). What the package declares is read from
// packaging/kde/; what it ships is read from its table row's payload with the
// readers of debtree_test.go: the tray's autostart entry and its launcher
// entry as regular files, the package's documentation and lintian overrides
// record, and nothing else - no conffile list and no maintainer script, so the
// entry leaves with the package and returns with every install. The base tree
// is the contrast that shows each scan sees a member when there is one. A red
// test here stops a package from being built wrong; it never touches a
// connection.
package lsm

import (
	"os"
	"slices"
	"strings"
	"testing"
)

const (
	kdeControlRelPath = "../../packaging/kde/control"
	kdePackagingDir   = "../../packaging/kde"
	// injected is what a committed control file carries in a field the
	// assembly computes: the placeholder the recipe replaces.
	injected = "(injected by the deb assembly)"
	// The tray's two entries and the lintian overrides record, as paths of the
	// package tree.
	autostartPath = "etc/xdg/autostart/snitch-tray.desktop"
	launcherPath  = "usr/share/applications/snitch-tray.desktop"
	overridesPath = "usr/share/lintian/overrides/snitch-kde"
)

// TestDebKdeControlDependsOnTheBaseAtItsOwnVersion (2.1): the KDE package
// depends on snitch at exactly its own version - both fields carry the one
// value the assembly injects - and on nothing else hard, so a tray can never
// run against a daemon of another release. It recommends a session bus, the
// tray's only runtime need, and pre-depends on nothing.
func TestDebKdeControlDependsOnTheBaseAtItsOwnVersion(t *testing.T) {
	fields := controlFields(t, repoText(t, kdeControlRelPath))
	if fields["Package"] != "snitch-kde" {
		t.Fatalf("Package: %q, want snitch-kde", fields["Package"])
	}
	for _, field := range []string{"Version", "Installed-Size"} {
		if fields[field] != injected {
			t.Fatalf("%s: %q, want the placeholder the recipe replaces: %q", field, fields[field], injected)
		}
	}
	if got, want := fields["Depends"], "snitch (= "+injected+")"; got != want {
		t.Fatalf("Depends: %q, want exactly %q: the base at this package's version, nothing else hard", got, want)
	}
	if value, ok := fields["Pre-Depends"]; ok {
		t.Fatalf("snitch-kde declares a Pre-Depends: %q", value)
	}
	if got, want := fields["Recommends"], "default-dbus-session-bus | dbus-session-bus"; got != want {
		t.Fatalf("Recommends: %q, want a session bus: %q", got, want)
	}
}

// TestDebKdeControlSuggestsPlasmaAndReplacesTheOldEntries (1.6): Plasma is
// suggested and never pulled in; and because the 1.2.0 base shipped the
// launcher entry (and the unreleased ff492b0 base the autostart entry as
// well), the KDE package breaks and replaces snitch below 1.3.0, the release
// that moves both, so an upgrade that installs both packages takes the files
// over without a file conflict. The package is files only: Architecture all.
func TestDebKdeControlSuggestsPlasmaAndReplacesTheOldEntries(t *testing.T) {
	fields := controlFields(t, repoText(t, kdeControlRelPath))
	for field, want := range map[string]string{
		"Architecture": "all",
		"Suggests":     "plasma-workspace, breeze-icon-theme",
		"Breaks":       "snitch (<< 1.3.0)",
		"Replaces":     "snitch (<< 1.3.0)",
	} {
		if got := fields[field]; got != want {
			t.Fatalf("%s: %q, want %q", field, got, want)
		}
	}
}

// TestDebKdeControlDescribesTheTray: the description says what the package is
// - the tray, its autostart and launcher entries - for the desktop it serves,
// names the package it depends on, and tells the truth about how it installs:
// no maintainer script, the autostart entry a regular file whose edit an
// upgrade replaces, where a system-wide change belongs instead, and where a
// user disables the tray (2.4). The Maintainer is the base's: the line the
// shared changelog recipe writes into every package.
func TestDebKdeControlDescribesTheTray(t *testing.T) {
	fields := controlFields(t, repoText(t, kdeControlRelPath))
	desc := strings.ToLower(fields["Description"])
	wants := []string{"tray", "plasma", "autostart", "launcher", "snitch package", "regular file", "no maintainer script", "~/.config/autostart"}
	for _, want := range wants {
		if !strings.Contains(desc, want) {
			t.Fatalf("the description lacks %q: %q", want, desc)
		}
	}
	if strings.Contains(desc, "postrm") {
		t.Fatalf("the description still speaks of a maintainer script: %q", desc)
	}
	base := controlFields(t, repoText(t, controlRelPath))["Maintainer"]
	if fields["Maintainer"] == "" || fields["Maintainer"] != base {
		t.Fatalf("Maintainer: %q, want the base's %q", fields["Maintainer"], base)
	}
}

// kdePackagingHolds reports whether packaging/kde holds an entry whose name
// ends with suffix: a conffile list, a shell script.
func kdePackagingHolds(t *testing.T, suffix string) bool {
	t.Helper()
	entries, err := os.ReadDir(kdePackagingDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), suffix) {
			return true
		}
	}
	return false
}

// TestDebKdeTreeShipsTheTwoEntriesAndNothingElse (2.3): the KDE tree installs
// the autostart entry and the launcher entry - the repository's one desktop
// file twice, 0644, byte-identical - and besides its own documentation
// directory (copyright and changelog) and its lintian overrides record
// (11.3, smokekde_test.go) nothing else: no binary, no unit, no sample
// rules, no maintainer script.
func TestDebKdeTreeShipsTheTwoEntriesAndNothingElse(t *testing.T) {
	row := debRowNamed(t, "snitch-kde")
	got := treePayload(t, row)
	for _, dest := range []string{autostartPath, launcherPath} {
		words := installWords(t, row, "/pkg/"+dest)
		if words[2] != "0644" || words[3] != "/src/desktop/snitch-tray.desktop" {
			t.Fatalf("/pkg/%s is installed as %q, want 0644 from /src/desktop/snitch-tray.desktop", dest, words)
		}
	}
	want := []string{autostartPath, launcherPath, "usr/share/doc/snitch-kde/copyright", "usr/share/doc/snitch-kde/changelog.Debian.gz", overridesPath}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("snitch-kde ships %q, want exactly %q", got, want)
	}
}

// TestDebKdeTreeDeclaresNoConffile (2.5): the autostart entry is a regular
// file, installed like the launcher entry, not a conffile. dpkg keeps a
// conffile on remove and does not restore one a script deleted, against 2.2;
// a regular file leaves with the package and returns with every install. So
// the tree names no DEBIAN/conffiles, and packaging/kde holds no conffile
// list.
func TestDebKdeTreeDeclaresNoConffile(t *testing.T) {
	if paths := treePaths(treeScript(t, debRowNamed(t, "snitch-kde"))); slices.Contains(paths, "DEBIAN/conffiles") {
		t.Fatalf("snitch-kde's tree names a conffile list: %q", paths)
	}
	if kdePackagingHolds(t, "conffiles") {
		t.Fatal("packaging/kde holds a conffile list: the autostart entry is a regular file")
	}
}

// maintainerScripts are the DEBIAN members dpkg runs by these very names.
var maintainerScripts = []string{"preinst", "postinst", "prerm", "postrm", "config", "triggers"}

// maintainerScriptLines returns the command lines that put a maintainer script
// into the tree, by absolute or relative path.
func maintainerScriptLines(lines []string) []string {
	var found []string
	for _, line := range lines {
		for _, word := range strings.Fields(line) {
			name := strings.TrimPrefix(strings.TrimPrefix(strings.Trim(word, `"`), "/pkg/"), "DEBIAN/")
			if slices.Contains(maintainerScripts, name) {
				found = append(found, line)
				break
			}
		}
	}
	return found
}

// debianPaths lists the DEBIAN members and directories the tree names by
// absolute path, each once and sorted; the recipe writes md5sums through a
// relative path after `cd /pkg`, which no path scan sees.
func debianPaths(t *testing.T, row debRow) []string {
	t.Helper()
	var members []string
	for _, path := range treePaths(treeScript(t, row)) {
		if strings.HasPrefix(path, "DEBIAN") {
			members = append(members, path)
		}
	}
	slices.Sort(members)
	return slices.Compact(members)
}

// TestDebKdeTreeRunsNoMaintainerScript (2.6): the KDE package's DEBIAN holds
// the control file besides the md5sums the recipe writes, and no maintainer
// script, so installing, upgrading or removing it starts, stops and enables
// nothing and changes no mode; packaging/kde holds no script either. The
// base tree is the contrast that proves the scan sees a script when there is
// one.
func TestDebKdeTreeRunsNoMaintainerScript(t *testing.T) {
	row := debRowNamed(t, "snitch-kde")
	if scripts := maintainerScriptLines(treeScript(t, row)); len(scripts) > 0 {
		t.Fatalf("snitch-kde would run a maintainer script: %q", scripts)
	}
	want := []string{"DEBIAN", "DEBIAN/control"}
	if got := debianPaths(t, row); !slices.Equal(got, want) {
		t.Fatalf("snitch-kde's DEBIAN members are %q, want exactly %q beside the generated md5sums", got, want)
	}
	if kdePackagingHolds(t, ".sh") {
		t.Fatal("packaging/kde holds a shell script: the package has no maintainer script")
	}
	if scripts := maintainerScriptLines(baseTree(t)); len(scripts) != 3 {
		t.Fatalf("the scan sees %d maintainer scripts in the base tree, want its three: %q", len(scripts), scripts)
	}
}
