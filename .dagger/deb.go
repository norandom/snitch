// The deb assembly (ci-debs task 5.4, desktop-split 1.2): every package as
// one function on the facade, built from one table. The answer an
// artifact-producing phase gives is the artifact, so `deb` returns the
// directory holding each package's `<name>_<version>_<arch>.deb` beside its
// bare-filename sha256 sidecar (the caller's --output), never a verdict:
// `snitch_<version>_amd64.deb`, the headless base,
// `snitch-kde_<version>_all.deb`, the Plasma tray's two desktop entries, and
// `snitch-hyprland_<version>_all.deb`, the compositor and bar snippets.
// `dagger check` keeps exactly the seven checks of the lint contract, which
// is why this is a plain function and not a +check. The binary source is
// DistroProof's own return - the forky dist the proof just verified
// checksum-for-checksum - so the base package can only ever pack the
// distro-identical pair the proof vouched for, and engine caching makes
// running the proof inside the assembly free after a standalone one. The
// front-end package ships files only, but it is built on the same gated
// chain: no clean tree and tag on HEAD, no package of any kind.
package main

import (
	"context"
	"fmt"
	"strings"

	"dagger/snitch/internal/dagger"
)

// debPackage is one row of the package table: what differs between the debs
// this function builds. Everything else - the recipe that finishes a tree,
// the epoch, the builder, the dpkg-deb flags, the sidecar - is written once
// below and shared by every row, so no package has a reproducibility
// property of its own (11.4).
type debPackage struct {
	// name is the Debian package name: the control file's Package, the
	// documentation directory, the first word of the changelog entry and of
	// the deb's file name. It reaches the tree script as DEB_PACKAGE.
	name string
	// arch is the control file's Architecture, and the last word of the
	// file name before .deb: amd64 for the package that holds the binaries,
	// all for a package of files only.
	arch string
	// payload is the script that installs the package's own files into
	// /pkg, install lines only: the directories, the repository's files,
	// and the DEBIAN members taken from the repository as they are (the
	// committed control included). What a package ships is this text.
	payload string
	// notes is the package's changelog entry: what it ships. Part of the
	// commit like every other file, and reaching the tree as DEB_CHANGELOG.
	notes string
}

// debPackages is the package table (design, "Batch / Job Contract"): one deb
// per row, in this order, answered in one directory. A new package is one
// more row - its payload and its notes as two constants, and its control file
// and whatever members it has under packaging/ - and nothing else in this
// file moves. The base comes first:
// every front end depends on it at this very version.
var debPackages = []debPackage{
	{name: "snitch", arch: "amd64", payload: debPayloadSnitch, notes: debNotesSnitch},
	{name: "snitch-kde", arch: "all", payload: debPayloadSnitchKde, notes: debNotesSnitchKde},
	{name: "snitch-hyprland", arch: "all", payload: debPayloadSnitchHyprland, notes: debNotesSnitchHyprland},
}

// file names the package's deb the way dpkg and apt read a version and an
// architecture from a file name: `<name>_<version>_<arch>.deb`.
func (p debPackage) file(version string) string {
	return p.name + "_" + version + "_" + p.arch + ".deb"
}

// debTreeOpen starts every tree: the shell stops at the first failed
// command (a half-assembled tree must never be packed), and nothing a
// redirection creates is writable by group or other. A constant of its own,
// so that no payload repeats it.
const debTreeOpen = `set -e
umask 022

`

// debPayloadSnitch installs the base package's own files into /pkg: the
// distro-proofed binaries, the repository's units, boot files and sample,
// and the DEBIAN members taken from packaging/ as they are.
const debPayloadSnitch = `
# The tree, one path per the payload table, every mode explicit: dpkg-deb
# does not normalize modes (research probe - a umask leak ships as a
# permission bit), so 022 plus install -m is the recipe, not a habit.
install -d -m 0755 \
	/pkg/DEBIAN \
	/pkg/usr/local/sbin \
	/pkg/usr/bin \
	/pkg/usr/lib/snitch \
	/pkg/usr/lib/systemd/system \
	/pkg/etc/default/grub.d \
	/pkg/etc/snitch \
	/pkg/usr/share/lintian/overrides

# The binaries the proof covered, nothing else: snitchd at the frozen unit
# contract path both shipped units name in ExecStart, the snitch command
# (the terminal client) where every PATH resolves it.
install -m 0755 /dist/snitchd /pkg/usr/local/sbin/snitchd
install -m 0755 /dist/snitch-linux-amd64 /pkg/usr/bin/snitch

# The repository's own files, shipped byte-identical (the payload table's
# source column): units enabled at boot by postinst, never started by it, the
# GRUB drop-in and its helper, the verified sample as the conffile payload,
# and the overrides record with its written justifications.
install -m 0644 /src/systemd/snitchd.service /pkg/usr/lib/systemd/system/snitchd.service
install -m 0644 /src/systemd/snitchd-trial-boot.service /pkg/usr/lib/systemd/system/snitchd-trial-boot.service
install -m 0644 /src/packaging/grub-snitch-lsm.cfg /pkg/etc/default/grub.d/snitch-lsm.cfg
install -m 0755 /src/packaging/lsm-cmdline.sh /pkg/usr/lib/snitch/lsm-cmdline
install -m 0644 /src/examples/rules.toml /pkg/etc/snitch/rules.toml
install -m 0644 /src/packaging/lintian-overrides /pkg/usr/share/lintian/overrides/snitch

# DEBIAN members taken from the repository as they are: the committed control
# (the recipe writes the build-computed fields into it), the conffile list,
# and the maintainer scripts, which are lsm-activation's and stay as they are.
install -m 0644 /src/packaging/control /pkg/DEBIAN/control
install -m 0644 /src/packaging/conffiles /pkg/DEBIAN/conffiles
install -m 0755 /src/packaging/postinst.sh /pkg/DEBIAN/postinst
install -m 0755 /src/packaging/postrm.sh /pkg/DEBIAN/postrm
install -m 0755 /src/packaging/prerm.sh /pkg/DEBIAN/prerm
`

// debPayloadSnitchKde installs the KDE package's own files into /pkg: the
// tray's autostart entry and its launcher entry, the repository's one desktop
// file twice, the package's lintian overrides record, and the DEBIAN control
// taken from packaging/kde/ as it is. No conffile list and no maintainer
// script (2.5, 2.6): the entries are regular files, so they leave with the
// package and return with every install, and installing, upgrading or removing
// it starts, stops and enables nothing. No binary, no unit: the tray is the
// snitch package's `snitch` command, which this package depends on, and the
// package's whole effect is its files.
const debPayloadSnitchKde = `
# Three directories and three files, every mode explicit like every package.
install -d -m 0755 \
	/pkg/DEBIAN \
	/pkg/etc/xdg/autostart \
	/pkg/usr/share/applications \
	/pkg/usr/share/lintian/overrides

# The autostart entry, started by every XDG session at login (Plasma
# included), and the launcher entry the desktop's menu resolves: the same
# file, byte-identical, and both regular files. The autostart entry is no
# conffile on purpose: dpkg keeps a conffile on remove, and does not restore
# one a maintainer script deleted, so the tray would outlive the package or
# never come back. An administrator's edit of the system entry is replaced on
# upgrade; a system-wide change belongs in a site or user autostart
# directory, which overrides the system entry, and so does a user who
# disables the tray for their own account (2.4).
install -m 0644 /src/desktop/snitch-tray.desktop /pkg/etc/xdg/autostart/snitch-tray.desktop
install -m 0644 /src/desktop/snitch-tray.desktop /pkg/usr/share/applications/snitch-tray.desktop

# The overrides record with its written justifications, in the base package's
# form (its packaging/lintian-overrides): lintian holds the autostart entry
# under /etc against the package because it is no conffile - the ruling above,
# taken on purpose - and holds the uncompressed members, which every package of
# this project shares. The file overrides exactly those tags and states why.
install -m 0644 /src/packaging/kde/lintian-overrides /pkg/usr/share/lintian/overrides/snitch-kde

# DEBIAN members taken from the repository as they are: the committed control
# alone (the recipe writes Version, Installed-Size and the base's version
# inside Depends into it). No conffile list, no maintainer script.
install -m 0644 /src/packaging/kde/control /pkg/DEBIAN/control
`

// Shared examples only. Users opt in by including a snippet.
const debPayloadSnitchHyprland = `
install -d -m 0755 \
 /pkg/DEBIAN \
 /pkg/usr/share/snitch/hyprland \
 /pkg/usr/share/lintian/overrides
install -m 0644 /src/packaging/hyprland/snitch.conf /pkg/usr/share/snitch/hyprland/snitch.conf
install -m 0644 /src/packaging/hyprland/snitch.lua /pkg/usr/share/snitch/hyprland/snitch.lua
install -m 0644 /src/packaging/hyprland/waybar-snitch.jsonc /pkg/usr/share/snitch/hyprland/waybar-snitch.jsonc
install -m 0644 /src/packaging/hyprland/lintian-overrides /pkg/usr/share/lintian/overrides/snitch-hyprland
install -m 0644 /src/packaging/hyprland/control /pkg/DEBIAN/control
`

const debNotesSnitchHyprland = `  * Hyprland configuration snippets for terminal questions and a
    Waybar example for the firewall state.`

// debNotesSnitch is the base package's changelog entry: what it ships.
const debNotesSnitch = `  * Built from the release tag by the ci-debs pipeline; the binaries
    are the distro-proofed pair, byte-identical from the Ubuntu 26.04
    and Debian forky build containers.`

// debNotesSnitchKde is the KDE package's changelog entry: what it ships.
const debNotesSnitchKde = `  * The KDE Plasma tray as its own package, split off from snitch: the
    autostart entry every XDG session starts at login, and the launcher
    entry - the same desktop file twice, both regular files. The tray itself
    is the snitch package's binary, which this package depends on at the
    same version.`

// debTreeScript finishes every package's tree: debTree runs the package's
// payload first and this recipe after it, once per package, so a second
// package is a second payload and never a second copy of the normalization.
// Every property in it is the design's reproducibility recipe (7.2), each one
// source- or probe-verified before this file was written; the script runs
// with the assembled values riding the container's environment (DEB_PACKAGE,
// DEB_CHANGELOG, DEB_VERSION, SOURCE_DATE_EPOCH), never interpolated into
// the text - a tag-shaped string stays data in every field, filename, sed
// replacement and shell word it touches.
const debTreeScript = `
# The documentation directory is the package's own: the license where policy
# puts it, and the changelog below. Every package gets both.
install -d -m 0755 "/pkg/usr/share/doc/$DEB_PACKAGE"
install -m 0644 /src/LICENSE "/pkg/usr/share/doc/$DEB_PACKAGE/copyright"

# changelog.Debian: the one generated file. A function of the package, the
# version, its entry's own text (DEB_CHANGELOG, the row's notes, part of the
# commit) and the epoch's deterministic date, and nothing else - no builder
# clock anywhere. gzip -9n: -n stores no original name and no timestamp, the
# two gzip header fields that would otherwise differ between clean rooms.
# The date runs under LC_ALL=C so its month and weekday spellings are the C
# locale's, not the builder's environment - the same pin the md5sums sort
# below carries. The maintainer line is the control's Maintainer, the same in
# every package.
{
	printf '%s (%s) unstable; urgency=medium\n\n' "$DEB_PACKAGE" "$DEB_VERSION"
	printf '%s\n' "$DEB_CHANGELOG"
	printf '\n -- %s  %s\n' 'Marius Ciepluch <wishinet@gmail.com>' "$(LC_ALL=C date -u -R -d "@$SOURCE_DATE_EPOCH")"
} > "/pkg/usr/share/doc/$DEB_PACKAGE/changelog.Debian"
gzip -9n -c "/pkg/usr/share/doc/$DEB_PACKAGE/changelog.Debian" > "/pkg/usr/share/doc/$DEB_PACKAGE/changelog.Debian.gz"
rm "/pkg/usr/share/doc/$DEB_PACKAGE/changelog.Debian"
chmod 0644 "/pkg/usr/share/doc/$DEB_PACKAGE/changelog.Debian.gz"

# DEBIAN/control: the committed control file the payload installed, edited
# in place. Version and Installed-Size are the two fields the payload table
# marks build-computed, so each whole line is the assembly's to write.
# Installed-Size sums the payload st_size and rounds up to KiB: content
# bytes, never block counts, which vary with the builder's filesystem and
# would leak the builder into the control file. A front-end package's
# Depends names the base at this package's version, and the committed file
# carries the same placeholder in both fields; only that word is replaced,
# so the relation itself stays the committed file's. dpkg-deb expands no
# variable (research), which is why the recipe does.
cd /pkg
KIB=$(find . -path ./DEBIAN -prune -o -type f -printf '%s\n' | awk '{s+=$1} END {printf "%d", (s+1023)/1024}')
sed -i \
	-e "s|^Version:.*|Version: $DEB_VERSION|" \
	-e "s|^Installed-Size:.*|Installed-Size: $KIB|" \
	-e "/^Depends:/ s|(injected by the deb assembly)|$DEB_VERSION|" \
	/pkg/DEBIAN/control
chmod 0644 /pkg/DEBIAN/control

# DEBIAN/md5sums: every payload file, the conffiles included per modern dpkg
# convention, one canonical order (LC_ALL=C sort over null-separated
# names), paths relative to the package root with no ./ prefix - the form
# dpkg's own verification reads. Pruning DEBIAN excludes control members
# without assuming every package ships an etc directory.
find . -path ./DEBIAN -prune -o -type f -printf '%P\0' | LC_ALL=C sort -z | xargs -0 md5sum > DEBIAN/md5sums
chmod 0644 DEBIAN/md5sums

# Every mtime set exactly to the epoch, after assembly: SOURCE_DATE_EPOCH
# clamps newer mtimes but preserves older ones (research's probe), so a
# recipe that only exported the variable could ship whatever predated the
# commit; the touch is what makes the tree a function of the commit alone.
find /pkg -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
`

// debTree is one package's tree script, three texts in the order they run:
// the strict shell, the package's payload, the recipe every package shares.
func debTree(pkg debPackage) string {
	return debTreeOpen + pkg.payload + debTreeScript
}

// debSidecarScript writes the deb's sha256 sidecar beside it, in the
// bare-filename form `sha256sum -c` reads; the file name rides the
// environment as DEBFILE, the debTreeScript rule.
const debSidecarScript = `cd /out && sha256sum "$DEBFILE" > "$DEBFILE.sha256"`

// The reproducibility record (7.2): each deb's sha256 is a function of these
// properties and nothing else - each is pinned where it lives, so a rebuild
// that holds them fixed can only rebuild the same bytes.
//
//   - the commit: DistroProof's guards (clean tree, tag on HEAD) refuse
//     everything else, and the preserved VCS stamp carries the commit into
//     both binaries; the proof's printed checksums are the binaries'
//     identity for that commit and reach the deb as its only binaries
//   - the package table: each row (name, architecture, payload, notes) and
//     the packaging/ files its payload installs are part of the commit, so
//     every package is built from the same checkout by the same recipe
//   - SOURCE_DATE_EPOCH: HEAD's committer timestamp, read once from the
//     owned .git at assembly time; it sets every tree mtime exactly (the
//     script's touch) and dpkg-deb's archive member stamps
//   - the version: the tag with its leading `v` stripped, charset-guarded;
//     it names the deb, the sidecar, the control fields (Version, and the
//     base's version inside a front end's Depends) and the changelog
//   - the builder: debian:forky (pins.go's imageDebian), whose dpkg-deb
//     1.23.11 the run's build line records; member ordering and ar headers
//     are dpkg-deb's deterministic path (dpkg >= 1.18.5)
//   - compression: -Znone - no compressor version anywhere near the
//     archive's bytes; gzip -9n touches only the changelog's own content,
//     with no stored name and no stored timestamp
//   - ownership and modes: --root-owner-group, umask 022, explicit install
//     -m everywhere - dpkg-deb normalizes neither, so both are the recipe's
//     to pin
//   - file lists: DEBIAN/md5sums' LC_ALL=C sorted enumeration, the
//     Installed-Size st_size sum, and the changelog's LC_ALL=C date - all
//     content-derived, never builder-environment-derived
//
// The clean-room rebuild (two invocations with cold engine state between
// them, holding these properties fixed) is the 7.2 evidence: identical
// sha256s or the recipe is wrong somewhere on this list.

// Deb assembles every package of the table (ci-debs requirements 4.1-4.6,
// 7.2; desktop-split 1.6, 2.1, 2.3, 2.6, 11.1, 11.4):
// `snitch_<version>_amd64.deb`, the distro-proofed forky binaries packaged
// together with the repository's units and verified sample, and
// `snitch-kde_<version>_all.deb`, the tray's autostart and launcher entries,
// and `snitch-hyprland_<version>_all.deb`, the compositor and bar snippets,
// in the pinned debian:forky builder, deterministically. The flow is
// guards-first like every build function here: DistroProof runs inside and
// refuses (clean tree, tag on HEAD) before any packaging work - every
// package is only ever one step of the same proven chain that links the
// binaries. The front end depends on the base at this very version, so the
// packages are always built, smoked and published together, never apart.
func (c *Snitch) Deb(
	ctx context.Context,
	// The repository root: the checkout whose guards DistroProof asserts,
	// whose packaging/ inputs, desktop entry, units, license and sample the
	// trees pack verbatim, and whose owned .git the epoch reads.
	// +defaultPath="/"
	source *dagger.Directory,
	// The release tag in its `v`-prefixed form (e.g. v0.4.0): the same
	// contract ReleaseBuild and DistroProof take - a tag on HEAD, no
	// default, because every honest invocation knows its tag and a
	// defaulted one would defeat the guard behind it.
	version string,
) (*dagger.Directory, error) {
	pkgVersion, err := debVersion(version)
	if err != nil {
		fmt.Println("deb: version: FAIL")
		return nil, err
	}

	// The binary source is the proof itself (the design pins the deb to
	// the forky builder's dpkg-deb, which reaches exactly this directory
	// through DistroProof's return): both distros build, the lists agree
	// or the whole assembly never starts, and the forky dist - the very
	// binaries the comparison covered - is what the base tree packs. Any
	// refusal inside the proof is the deb's binary-source failure.
	dist, err := c.DistroProof(ctx, source, version)
	if err != nil {
		fmt.Println("deb: binary-source: FAIL")
		return nil, fmt.Errorf("deb: binary-source: %w", err)
	}
	fmt.Println("deb: binary-source")

	// The assembly state every package builds from: the pinned builder, the
	// owned mounts, the sample check done, and the values the recipes read
	// from the environment. The builder's dpkg-deb names itself once.
	shared := debContainer(source, dist).WithEnvVariable("DEB_VERSION", pkgVersion)
	ctr, epoch, err := debAssembly(ctx, shared)
	if err != nil {
		return nil, err
	}
	builder, err := debBuilder(ctx, ctr)
	if err != nil {
		fmt.Println("deb: build: FAIL")
		return nil, fmt.Errorf("deb: build: %w", err)
	}

	// One tree and one build per table row, each on its own branch of that
	// one state: a package's tree starts from the empty /pkg the builder
	// holds, so nothing one package installs can sit in another's. The
	// answer is one directory holding every deb beside its sidecar; the
	// caller's --output decides where they land, never the source tree on
	// the host.
	out := dag.Directory()
	for _, pkg := range debPackages {
		built, err := debOne(ctx, ctr, pkg, pkgVersion, epoch, builder)
		if err != nil {
			return nil, err
		}
		file := pkg.file(pkgVersion)
		out = out.
			WithFile(file, built.File(file)).
			WithFile(file+".sha256", built.File(file+".sha256"))
	}
	fmt.Println("deb: PASS")
	return out, nil
}

// debOne builds one package on the shared state: its tree, its deb, its
// sidecar. It answers the /out directory holding exactly the two files.
func debOne(ctx context.Context, ctr *dagger.Container, pkg debPackage, version, epoch, builder string) (*dagger.Directory, error) {
	tree, err := debAssemble(ctx, ctr, pkg, epoch)
	if err != nil {
		return nil, err
	}
	return debPack(ctx, tree, pkg, version, builder)
}

// debVersion derives the package version from the release tag and refuses
// what could not be one. An empty version would name a package for nothing;
// the same refusal as the other build functions, by name, before any work
// runs. The package version is the tag stripped of its leading `v` (design's
// 4.1 derivation: v0.4.0 → 0.4.0). Debian versions are a closed charset -
// digits, letters, . + - ~ - and this string lands in control fields (a
// front end's Depends included), a filename, the changelog and sed
// replacements; a tag outside it would assemble a broken package from valid
// pieces instead of failing, so it is refused here in the guards' style.
func debVersion(version string) (string, error) {
	if version == "" {
		return "", fmt.Errorf("deb: version: the release tag is required (e.g. v0.4.0)")
	}
	pkgVersion := strings.TrimPrefix(version, "v")
	if pkgVersion == "" || strings.IndexFunc(pkgVersion, badDebVersionChar) >= 0 {
		return "", fmt.Errorf("deb: version: %q is not a package version (a v-prefixed tag of digits, letters, dots, and -+~)", version)
	}
	return pkgVersion, nil
}

// debAssembly is the state every package builds from: the container with the
// sample check done and SOURCE_DATE_EPOCH read once. The sample the base
// ships as a conffile is proven by the daemon's own root-less check before
// anything is packed: the forky-built snitchd the proof just produced runs
// `check` against the repo file the tree installs at /etc/snitch/rules.toml.
// The check exits 0 on a valid file while still printing one `unresolved:`
// line per path pattern with no executable on this container - the daemon's
// own tolerated state (it maps what exists and starts), so exit status alone
// is the verdict, and the output prints as the run's evidence.
func debAssembly(ctx context.Context, ctr *dagger.Container) (*dagger.Container, string, error) {
	sample, err := ctr.
		WithExec([]string{"/dist/snitchd", "check", "-rules", "examples/rules.toml"}).
		Stdout(ctx)
	if err != nil {
		fmt.Println("deb: sample check: FAIL")
		return nil, "", fmt.Errorf("deb: sample check: %w", err)
	}
	fmt.Print(sample)
	fmt.Println("deb: sample check")

	// The epoch: SOURCE_DATE_EPOCH is the HEAD commit's timestamp (`git
	// log -1 --pretty=%ct`), read from the owned .git mount by the running
	// uid - the guards pattern, because git refuses a repository owned by
	// another uid. The same source that satisfied the tag guard makes this
	// the same number both doors compute for the same commit. It is read
	// here, once, before any tree exists, so every package of this run
	// stamps its files with the one number.
	epoch, err := ctr.WithExec([]string{"git", "-C", "/src", "log", "-1", "--pretty=%ct"}).Stdout(ctx)
	if err != nil {
		fmt.Println("deb: epoch: FAIL")
		return nil, "", fmt.Errorf("deb: epoch: %w", err)
	}
	sde := strings.TrimSpace(epoch)
	if sde == "" {
		fmt.Println("deb: epoch: FAIL")
		return nil, "", fmt.Errorf("deb: epoch: SOURCE_DATE_EPOCH: the commit holds no time")
	}
	return ctr.WithEnvVariable("SOURCE_DATE_EPOCH", sde), sde, nil
}

// debBuilder lets the pinned builder's dpkg-deb name itself: 7.2 evidence,
// so the version that builds steps forward (the golang image's Go did the
// same in DistroBuild). Everything that can vary a byte is pinned by now;
// dpkg-deb's own ordering and ar headers have been deterministic since
// 1.18.x, which is why the version line is evidence and not a variable to
// control.
func debBuilder(ctx context.Context, ctr *dagger.Container) (string, error) {
	builder, err := ctr.WithExec([]string{"sh", "-c", "dpkg-deb --version | head -n 1"}).Stdout(ctx)
	if err != nil {
		return "", fmt.Errorf("dpkg-deb did not name its version: %w", err)
	}
	return strings.TrimSpace(builder), nil
}

// debAssemble runs one package's tree script on the shared state: the
// package's payload, then the recipe, with the row's values (its name, its
// changelog entry) in the environment beside the version and the epoch. The
// tree is exactly the payload table, generated control, changelog and md5sums
// included, every mode explicit, every mtime set to the epoch; the script's
// own comments carry the recipe's per-property reasons.
func debAssemble(ctx context.Context, ctr *dagger.Container, pkg debPackage, epoch string) (*dagger.Container, error) {
	ctr = ctr.
		WithEnvVariable("DEB_PACKAGE", pkg.name).
		WithEnvVariable("DEB_CHANGELOG", pkg.notes).
		WithExec([]string{"sh", "-c", debTree(pkg)})
	if _, err := ctr.Sync(ctx); err != nil {
		fmt.Printf("deb: tree %s: FAIL\n", pkg.name)
		return nil, fmt.Errorf("deb: tree %s: %w", pkg.name, err)
	}
	fmt.Printf("deb: tree %s: SOURCE_DATE_EPOCH %s\n", pkg.name, epoch)
	return ctr, nil
}

// debPack builds the deb from the assembled tree and writes its sidecar: the
// design's exact flag set, --root-owner-group so the builder's uid/gid cannot
// leak into the archive, -Znone so compression is removed entirely rather
// than made uniform (the liblzma 5.8.3/5.8.4 skew between the distros would
// otherwise make "the same bytes" depend on which distro packed them),
// --uniform-compression so all members follow the one setting, and an
// explicit archive path so the deb's name is a function of the table row and
// the version, not of the directory the tree happened to sit in. The sidecar
// is written beside the deb in the shape release assets use (pins.go's
// release-asset note), carrying the bare filename. It answers /out.
func debPack(ctx context.Context, ctr *dagger.Container, pkg debPackage, version, builder string) (*dagger.Directory, error) {
	file := pkg.file(version)
	ctr = ctr.WithExec([]string{
		"dpkg-deb", "--root-owner-group", "--uniform-compression",
		"-Znone", "--build", "/pkg", "/out/" + file,
	})
	if _, err := ctr.Sync(ctx); err != nil {
		fmt.Printf("deb: build %s: FAIL\n", pkg.name)
		return nil, fmt.Errorf("deb: build %s: %w", pkg.name, err)
	}
	fmt.Printf("deb: build %s: %s\n", pkg.name, builder)

	ctr = ctr.WithEnvVariable("DEBFILE", file).
		WithExec([]string{"sh", "-c", debSidecarScript})
	if _, err := ctr.Sync(ctx); err != nil {
		fmt.Printf("deb: sha256 %s: FAIL\n", pkg.name)
		return nil, fmt.Errorf("deb: sha256 %s: %w", pkg.name, err)
	}
	out := ctr.Directory("/out")
	sum, err := out.File(file + ".sha256").Contents(ctx)
	if err != nil {
		fmt.Printf("deb: sha256 %s: FAIL\n", pkg.name)
		return nil, fmt.Errorf("deb: sha256 %s: %w", pkg.name, err)
	}
	// The checksum line prints as the run's own evidence, like every build
	// function's proof of what it produced.
	fmt.Print(sum)
	fmt.Printf("deb: sha256 %s\n", pkg.name)
	return out, nil
}

// badDebVersionChar reports whether a rune cannot appear in the package
// version: deb versions admit digits, letters and . + - ~ (a leading colon
// would become an epoch marker, whitespace and shell metacharacters would
// not survive the fields, the filename or the sed replacements that carry
// the version), so the guard refuses any tag outside it loudly instead of
// letting the assembly build a package no dpkg would trust.
func badDebVersionChar(r rune) bool {
	switch {
	case r >= '0' && r <= '9':
		return false
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		return false
	case r == '.' || r == '+' || r == '-' || r == '~':
		return false
	}
	return true
}

// debContainer is the assembly environment: debian:forky (pins.go's
// imageDebian) - the pinned 7.2 builder, dpkg-deb 1.23.11, whose version
// the run records - with the one piece of scaffolding the bare base lacks:
// git, because SOURCE_DATE_EPOCH reads the mounted repository's history
// and the golang image's git is not there (distroBuildContainer's aptGit
// reason, without curl: nothing here fetches, the binaries arrive as the
// proof's directory, not a download). The runner-uid pattern again: uid
// 1001, name runner, and the owned /src mount is load-bearing exactly as
// it is for the build guards - git refuses to read a repository owned by
// another uid, so the owned mount is what lets the epoch read the checkout
// the same way every stamp and guard before it did. /pkg and /out are
// pre-created 0755 and handed to the runner, so assembly writes need no
// root anywhere: --root-owner-group pins the archive's ownership anyway,
// and keeping the whole chain one uid means file ownership inside the
// builder is byte-irrelevant, not just archive-irrelevant. Each package is
// assembled on its own branch of this state, so each finds /pkg empty.
func debContainer(source, dist *dagger.Directory) *dagger.Container {
	return dag.Container().
		From(imageDebian).
		WithExec([]string{"apt-get", "update"}).
		WithExec([]string{"apt-get", "install", "-y", "--no-install-recommends", aptGit}).
		WithExec([]string{"useradd", "-m", "-u", "1001", "runner"}).
		WithExec([]string{"install", "-d", "-m", "0755", "-o", "1001", "-g", "1001", "/pkg", "/out"}).
		WithUser("runner").
		WithEnvVariable("HOME", "/home/runner").
		WithMountedDirectory("/src", source, dagger.ContainerWithMountedDirectoryOpts{Owner: "1001:1001"}).
		WithMountedDirectory("/dist", dist, dagger.ContainerWithMountedDirectoryOpts{Owner: "1001:1001"}).
		WithWorkdir("/src")
}
