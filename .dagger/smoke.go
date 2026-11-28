// The in-container deb smoke (ci-debs tasks 6.1-6.4, requirements 4.3, 4.4,
// 5.3, 5.4; desktop-split task 1.3, requirements 1.3, 1.4, 1.6, 11.2): the
// deb installed and driven for real in each contract distro's own userspace,
// inside containers, from one `dagger call`. The assertions are the design's
// groups - ci-debs' ten and desktop-split's eleventh and twelfth, the base
// alone and the upgrade from the released 1.2.0 package - every one named in
// the log as it passes or fails, and any failure exits non-zero naming its
// group.
//
// The mechanism was decided by probing, and the committed shape is what the
// probes left standing:
//
//   - A dagger engine container cannot run systemd. Every exec the engine
//     runs shares one pid namespace whose PID 1 is runc's own init shim (a
//     probe exec landed at NSpid 19 while `ps` showed 1 .init), so /sbin/init
//     in an exec is never PID 1 and refuses - "Explicit --user argument
//     required to run as user manager", exit 1. The unprivileged-namespace
//     route is closed too: `unshare --user` in an engine container fails with
//     "Operation not permitted".
//   - The docker recipe the research pinned (privileged, --cgroupns=host,
//     tmpfs on /run and /run/lock, policy-rc.d exit 0, ENV container=docker)
//     boots a real systemd to `is-system-running: running` and starts a
//     oneshot unit to `Result=success / ExecMainStatus=0` - probed both raw
//     on this docker-ce host and through the engine (see the smoke's
//     docker-socket step).
//   - So the smoke drives the host's docker daemon through its socket, which
//     the function takes as an argument: the GHA runner and every docker-ce
//     or rootful-podman workstation expose /var/run/docker.sock, and the
//     socket is the same door in CI and locally, which is the parity the
//     feature exists for (R1.2). The engine-run driver container holds only
//     the pinned docker CLI (a transport, never a build tool), the deb under
//     test, and the assertion scripts; the sibling containers it boots under
//     the host daemon are the actual per-distro smoke containers.
package main

import (
	"context"
	"fmt"
	"strings"

	"dagger/snitch/internal/dagger"
)

// smokeDriverScript is the smoke's coordinator, running in the engine's
// driver container. It boots the sibling (the research's docker recipe, plus
// a tmpfs over /sys/fs/bpf: bpffs is where eBPF pins must live, so an empty
// tmpfs there makes the loaded-maps step fail where every kernel behaves the
// same and the daemon can never reach a host-global LSM attach on a machine
// whose LSM list does include bpf - both doors then see the one expected
// journal signature, and the smoke can never attach anything), waits for
// systemd to reach a stable state, stages the deb, and runs one script per
// assertion group through `docker exec -i bash -s` (stdin, so group scripts
// never nest shell inside shell). Step lines print as they complete; a
// failing group prints its own evidence line before exiting non-zero, so the
// failing group is always named in the log. The EXIT trap removes the
// sibling: a privileged container must never outlive its smoke run, whatever
// the run's outcome. Every value the scripts parameterize rides the
// environment (DISTRO, IMAGE, DEBFILE, PKGVER, and for the released 1.2.0
// package the upgrade group starts from, OLDDEB_URL and OLDDEB_SHA256),
// never string interpolation - the debTreeScript rule, same reason.
const smokeDriverScript = `#!/usr/bin/env bash
set -uo pipefail
exec > >(tee /smoke/smoke.log) 2>&1

D="$DISTRO"
S="snitch-smoke-$D-$$-$RANDOM"

step() { echo "smoke: $D: $*"; }
die()  { echo "smoke: $D: $*"; exit 1; }
cleanup() { docker rm -f "$S" >/dev/null 2>&1 || true; }
trap cleanup EXIT

# The released 1.2.0 package, the before of group 12's upgrade: fetched
# once per smoke run, here in the driver (the one place with curl and the
# trust store), and checked against the digest pinned in pins.go - not
# against the release sidecar, which is not fetched, so nothing the run
# downloads can vouch for itself. Before the sibling boots: a release host
# that does not answer then costs seconds and leaves no container behind.
curl -fsSL -o /tmp/old.deb "$OLDDEB_URL" || die "stage: the released 1.2.0 deb could not be fetched from $OLDDEB_URL"
printf '%s  %s\n' "$OLDDEB_SHA256" /tmp/old.deb | sha256sum -c - >/dev/null \
	|| die "stage: the fetched 1.2.0 deb is not the pinned release (sha256 mismatch)"

# The sibling: the distro smoke container itself, systemd as PID 1. policy-rc.d
# is written after the systemd install (the probed order: nothing in the base
# tries to invoke an init before systemd exists), and it is exit 0 so apt in
# the container can configure packages without starting daemons out from
# under the boot.
docker rm -f "$S" >/dev/null 2>&1 || true
docker run -d --name "$S" \
	--privileged \
	--cgroupns=host \
	--tmpfs /run \
	--tmpfs /run/lock \
	--tmpfs /sys/fs/bpf \
	-e container=docker \
	"$IMAGE" bash -c '
		apt-get update -qq &&
		apt-get install -y -qq systemd systemd-sysv dbus >/dev/null 2>&1 &&
		printf "exit 0\n" > /usr/sbin/policy-rc.d &&
		chmod +x /usr/sbin/policy-rc.d &&
		exec /sbin/init
	' >/dev/null || die "sibling boot: docker run refused"

# Wait for the boot, bounded: while apt is still installing, systemctl does
# not exist yet ("starting"); systemd then reports offline, and finally
# running (degraded is accepted: the docker environment fails units that have
# nothing to do with the deb, and every deb assertion below names its own
# state anyway). 60 tries * 5 s covers the ~2 min install on a cold host.
state=starting
for _ in $(seq 1 60); do
	# is-system-running exits non-zero for every state but running, degraded
	# included, so the exit status says nothing here: only the word counts.
	state=$(docker exec "$S" systemctl is-system-running 2>/dev/null)
	[ -n "$state" ] || state=starting
	case "$state" in
		running|degraded) break ;;
		failed) die "sibling boot: systemd reached state failed" ;;
	esac
	sleep 5
done
case "$state" in
	running|degraded) step "sibling boot: systemd is-system-running: $state" ;;
	*) die "sibling boot: systemd never reached a stable state (last: $state)" ;;
esac

# The deb under test, staged through the same socket (docker cp streams the
# driver's copy; the sibling never reaches back into the engine).
docker cp "/deb/$DEBFILE" "$S:/deb.deb" || die "stage: the deb never reached the sibling"
step "stage: $DEBFILE"
docker cp /tmp/old.deb "$S:/old.deb" || die "stage: the released 1.2.0 deb never reached the sibling"
step "stage: the released 1.2.0 deb, sha256 verified against the pin"

# The tray exercise's props: the stand-in the module built (a pipeline tool,
# never inside any package) and the repo's tray-check harness, staged beside
# the installed package.
docker exec "$S" install -d -m 0755 /smoke
docker cp /smoke/fakedaemon "$S:/smoke/fakedaemon" || die "stage: the stand-in never reached the sibling"
docker cp /smoke/tray-check.sh "$S:/smoke/tray-check.sh" || die "stage: the harness never reached the sibling"
docker exec "$S" chmod 0755 /smoke/fakedaemon

# group runs one assertion group's script inside the sibling. The group's
# script prints its evidence and, on failure, its own FAIL line before its
# non-zero exit; the driver adds the verdict, so both the detail and the
# group's name are in the log.
group() {
	local name=$1 script=$2
	if docker exec -i -e DISTRO="$D" -e PKGVER="$PKGVER" "$S" bash -s < "/smoke/groups/$script"; then
		step "$name: PASS"
	else
		die "$name: FAIL"
	fi
}

group "1 conffile-keep over the authored rules" "1-conffile-keep.sh"
group "2 fresh install" "2-fresh-install.sh"
group "3 unit verify" "3-unit-verify.sh"
group "4 trial-boot start" "4-trial-boot.sh"
group "5 daemon journal signature" "5-daemon-journal.sh"
group "6 installed-path check" "6-installed-check.sh"
group "7 tray -version from PATH" "7-tray-version.sh"
group "8 tray headless" "8-tray-headless.sh"
group "9 boot setting" "9-boot-setting.sh"
# Groups 11 and 12 run in the sibling after 9's purge, which leaves no trace
# of the package - the state both begin from: a host without snitch, for the
# base alone, and a host that never had the split packages, for the upgrade.
# They run before the lintian step because that step judges the deb FILE in
# this driver, not the sibling, and stays the smoke's last word.
group "11 base alone" "11-base-alone.sh"
group "12 upgrade from 1.2.0" "12-upgrade.sh"

# Group 10 runs HERE, not in the sibling: lintian judges the deb FILE against
# the policy profile - no installed state involved - and this driver IS the
# distro (same base image, same apt, its own lintian), which is what R5.4's
# per-distro tags mean: forky's 2.144 and ubuntu's 2.129 each render their own
# verdict over the one published deb. The committed threshold is --fail-on
# error: an error-class tag fails the smoke (after the package's own shipped
# overrides are honored - overrides live inside the deb, lintian reads them
# from there), while warnings and info print for the record the docs task
# lists. --display-info widens the record to the info class; --show-overrides
# keeps what was overridden visible, so the record shows the whole truth.
if lintian --profile debian --display-info --show-overrides --color never --fail-on error "/deb/$DEBFILE"; then
	step "10 lintian: PASS"
else
	die "10 lintian: FAIL: an above-threshold tag (the lines above name it)"
fi
`

// smokeConffileKeepScript is assertion group 1 (the design's conffile
// contract, 4.3/4.6): a rules.toml that predates the package - authored by the
// deploy flow, not by dpkg - survives the package's first install untouched,
// and the shipped sample is parked beside it instead of clobbering it. The
// authored content is a valid rules file (the deploy flow writes real rules,
// not markers), and the parked suffix this dpkg writes in the
// no-previous-version case is .dpkg-dist (probed on the pinned forky
// dpkg-deb 1.23.11: .dpkg-new belongs to the upgrade-over-registered-conffile
// case, and this group's scenario is the first install).
const smokeConffileKeepScript = `#!/usr/bin/env bash
set -uo pipefail
die() { echo "smoke: $DISTRO: 1 conffile-keep: FAIL: $*"; exit 1; }
say() { echo "smoke: $DISTRO: 1 conffile-keep: $*"; }

# The pre-authored rules of a deployed host (deploy-service's pyinfra flow
# owns /etc/snitch; the sample this package ships is only the fresh start).
install -d -m 0755 /etc/snitch
cat > /etc/snitch/rules.toml <<'AUTHORED'
# rules.toml - authored on this host by the deploy flow, never by the package.
[[program]]
name  = "backup"
paths = ["/usr/local/bin/backup"]

[[rule]]
program = "backup"
to      = "backup.example.internal"
proto   = "tcp"
port    = 443
verdict = "allow"
note    = "the backup job's repository, allowed by name"
AUTHORED
sha256sum /etc/snitch/rules.toml > /tmp/authored.sha

dpkg -i --force-confdef --force-confold /deb.deb >/tmp/g1.out 2>&1 || {
	rc=$?
	cat /tmp/g1.out
	die "dpkg -i over the authored rules exited $rc"
}
grep -q "Setting up snitch" /tmp/g1.out || { cat /tmp/g1.out; die "dpkg never set the package up"; }

# The authored file must survive byte-for-byte (sha over itself, before and
# after, is the byte-for-byte comparison).
sha256sum -c /tmp/authored.sha >/dev/null || die "the authored rules.toml was NOT preserved"

# And the shipped sample must be parked, byte-equal to the deb's own member.
[ -f /etc/snitch/rules.toml.dpkg-dist ] || die "no parked sample at /etc/snitch/rules.toml.dpkg-dist"
dpkg-deb --fsys-tarfile /deb.deb | tar -xO ./etc/snitch/rules.toml > /tmp/sample.toml \
	|| die "the deb's sample member could not be extracted"
cmp -s /tmp/sample.toml /etc/snitch/rules.toml.dpkg-dist \
	|| die "the parked file is not byte-equal to the deb's shipped sample"
cmp -s /tmp/sample.toml /etc/snitch/rules.toml \
	&& die "the shipped sample replaced the authored file - the conffile mechanism is broken"

say "authored rules preserved byte-for-byte ($(cut -d" " -f1 /tmp/authored.sha)); sample parked as /etc/snitch/rules.toml.dpkg-dist"
`

// smokeFreshInstallScript is assertion group 2 (4.3's fresh-install state,
// proven as the design's "fresh container" scenario): purge first - dpkg -P
// takes the container back to a no-traces state, conffiles included even when
// locally modified (probed), so group 1's authored era leaves nothing behind -
// then a plain dpkg -i must install and configure the package with no
// dependencies pulled in, and every payload file the design's table lists
// must land byte-equal to the deb's own members, the two binaries executable.
const smokeFreshInstallScript = `#!/usr/bin/env bash
set -uo pipefail
die() { echo "smoke: $DISTRO: 2 fresh install: FAIL: $*"; exit 1; }
say() { echo "smoke: $DISTRO: 2 fresh install: $*"; }

[ -z "${DPKG_ROOT:-}" ] || die "DPKG_ROOT is set (${DPKG_ROOT}) during fresh install; expected empty/unset"
printf '%s' "${DPKG_ROOT:-}" > /tmp/g2.dpkg_root

dpkg --purge snitch >/dev/null 2>&1 || die "dpkg --purge left the package behind"
dpkg -i /deb.deb >/tmp/g2.out 2>&1 || {
	rc=$?
	cat /tmp/g2.out
	die "dpkg -i on the fresh container exited $rc"
}

# Installed and configured, no unmet dependencies ("install ok installed" is
# unreachable while dependencies - which the package declares none of - wait).
dpkg -s snitch > /tmp/g2.s 2>/dev/null || die "dpkg -s knows nothing of snitch"
grep -q "^Status: install ok installed" /tmp/g2.s || die "status is not install ok installed (unmet dependencies?)"
grep -q "^Version: $PKGVER" /tmp/g2.s || die "installed version is not $PKGVER"

# The payload table, every file byte-equal to the deb's own member: the GRUB
# drop-in and helper, the units unpacked at /usr/lib/systemd/system, the sample
# at /etc/snitch/rules.toml, the binaries, doc, and overrides.
mkdir -p /tmp/expect
dpkg-deb --fsys-tarfile /deb.deb | tar -x -C /tmp/expect || die "the deb's members could not be extracted"
# checked counts the rows as they pass every check, so the closing line
# reports the table's size and not a number kept by hand.
checked=0
while read -r want_mode f; do
	[ -f "/tmp/expect/$f" ] || die "the deb ships no $f"
	[ -f "/$f" ] || die "/$f did not land on the fresh install"
	owner=$(stat -c '%u:%g' "/$f") || die "stat owner failed for /$f"
	[ "$owner" = "0:0" ] || die "/$f owner is $owner, expected 0:0"
	mode=$(stat -c '%04a' "/$f") || die "stat mode failed for /$f"
	[ "$mode" = "$want_mode" ] || die "/$f mode is $mode, expected $want_mode"
	cmp -s "/tmp/expect/$f" "/$f" || die "/$f is not byte-equal to the deb's member"
	want_sha=$(sha256sum "/tmp/expect/$f" | awk '{print $1}')
	got_sha=$(sha256sum "/$f" | awk '{print $1}')
	[ "$got_sha" = "$want_sha" ] || die "/$f sha256 $got_sha != deb member $want_sha"
	checked=$((checked + 1))
done <<'PAYLOAD'
0644 etc/default/grub.d/snitch-lsm.cfg
0644 etc/snitch/rules.toml
0755 usr/lib/snitch/lsm-cmdline
0644 usr/lib/systemd/system/snitchd.service
0644 usr/lib/systemd/system/snitchd-trial-boot.service
0755 usr/local/sbin/snitchd
0755 usr/bin/snitch
0644 usr/share/doc/snitch/copyright
0644 usr/share/doc/snitch/changelog.Debian.gz
0644 usr/share/lintian/overrides/snitch
PAYLOAD
test -x /usr/local/sbin/snitchd && test -x /usr/bin/snitch && test -x /usr/lib/snitch/lsm-cmdline \
	|| die "a shipped executable lost its executable bit"

say "Status 'install ok installed', version $PKGVER; all $checked payload files owned 0:0, exact modes, sha256/byte-equal to the deb; executables runnable"
`

// smokeUnitVerifyScript is assertion group 3 (5.3's parse verification):
// systemd-analyze verify on both shipped units in the installed location -
// the distro's own systemd judging the package's units. The verifier's exit
// code is the verdict; any note it prints is evidence, not pass criteria.
const smokeUnitVerifyScript = `#!/usr/bin/env bash
set -uo pipefail
die() { echo "smoke: $DISTRO: 3 unit verify: FAIL: $*"; exit 1; }
say() { echo "smoke: $DISTRO: 3 unit verify: $*"; }
out=$(systemd-analyze verify /usr/lib/systemd/system/snitchd.service /usr/lib/systemd/system/snitchd-trial-boot.service 2>&1) || {
	echo "$out"
	die "$(echo "$out" | head -1)"
}
[ -z "$out" ] || say "verifier notes: $(echo "$out" | head -3)"
say "systemd-analyze verify: both shipped units clean"
`

// smokeTrialBootScript is assertion group 4 (5.3's headless-trial assert):
// the trial-boot oneshot needs no kernel objects, so it must fully run in the
// container - Result=success, ExecMainStatus=0 (the daemon's end -at-boot
// path, against the StateDirectory the unit itself provisions). The units
// landed on a booted system, so daemon-reload runs first - the same step an
// operator's deploy flow runs after placing units.
const smokeTrialBootScript = `#!/usr/bin/env bash
set -uo pipefail
die() { echo "smoke: $DISTRO: 4 trial-boot: FAIL: $*"; exit 1; }
say() { echo "smoke: $DISTRO: 4 trial-boot: $*"; }
systemctl daemon-reload || die "daemon-reload refused the installed units"
systemctl start snitchd-trial-boot.service || die "the oneshot did not start"
show=$(systemctl show snitchd-trial-boot.service -p Result -p ExecMainStatus)
echo "$show" | grep -qx "Result=success" || { echo "$show"; die "Result is not success"; }
echo "$show" | grep -qx "ExecMainStatus=0" || { echo "$show"; die "ExecMainStatus is not 0"; }
journalctl -u snitchd-trial-boot.service --no-pager -q | tail -3
say "the oneshot fully ran headless: Result=success, ExecMainStatus=0"
`

// smokeDaemonJournalScript is assertion group 5 (5.3's expected state of the
// real daemon on a headless container): snitchd.service starts, its daemon
// resolves the binary (systemd found ExecStart) and the rules (its own first
// startup step, whose mode line only prints when the rules parsed), then
// fails at the kernel step - the pinned-maps load, stopped by the /sys/fs/bpf
// tmpfs the sibling boots with, on every host the same way. The journal
// therefore must carry the pin-dir/load/attach failure signature and must
// not carry any missing-file error: a missing ExecStart binary or an absent
// rules file is a packaging error, not an environment limitation.
const smokeDaemonJournalScript = `#!/usr/bin/env bash
set -uo pipefail
die() { echo "smoke: $DISTRO: 5 daemon journal: FAIL: $*"; exit 1; }
say() { echo "smoke: $DISTRO: 5 daemon journal: $*"; }
systemctl start snitchd.service || true   # the daemon is expected to exit on the kernel step; the journal is the assert
sleep 6                                    # RestartSec=2: at least one full restart cycle leaves its signature
j=$(journalctl -u snitchd.service --no-pager -q)
[ -n "$j" ] || die "the journal holds nothing for snitchd.service"
sig=$(echo "$j" | grep -E "snitchd: (pin dir|load|attach):" | head -1) || die "no pin-dir/load/attach failure signature in the journal"
echo "$sig"
if echo "$j" | grep -iq "no such file"; then
	echo "$j" | grep -i "no such file" | head -3
	die "the journal carries a missing-file error - a packaging error, not a kernel limitation"
fi
echo "$j" | grep -q "snitchd: mode: monitor (" || die "the daemon never reached its mode decision - the rules never loaded"
systemctl stop snitchd.service 2>/dev/null || true   # stop the restart churn; the signature stays recorded in the journal
say "signature present with no missing-file error; rules parsed (mode decided) before the kernel step"
`

// smokeInstalledCheckScript is assertion group 6 (4.3's fresh-install start
// condition proven as far as headless allows): the installed daemon's own
// rules check over the installed sample path must exit 0. The check prints
// one unresolvable-path line per program this container does not have - the
// daemon's documented tolerated state, mapped not enforced (the same output
// the deb assembly accepted when it proved the sample before packing it).
const smokeInstalledCheckScript = `#!/usr/bin/env bash
set -uo pipefail
die() { echo "smoke: $DISTRO: 6 installed check: FAIL: $*"; exit 1; }
say() { echo "smoke: $DISTRO: 6 installed check: $*"; }
out=$(/usr/local/sbin/snitchd check -rules /etc/snitch/rules.toml 2>&1) || {
	rc=$?
	echo "$out"
	die "snitchd check exited $rc"
}
[ -n "$out" ] && echo "$out" | tail -3
say "snitchd check -rules /etc/snitch/rules.toml: exit 0 on the installed sample"
`

// smokeTrayVersionScript is assertion group 7 (4.4, 5.3): the tray binary
// the deskop entry's Exec= and every operator shell must resolve does
// resolve from PATH, and it answers the version it was linked with - the
// same assertion every build function runs, here against the installed
// package's own binary instead of the build's output.
const smokeTrayVersionScript = `#!/usr/bin/env bash
set -uo pipefail
die() { echo "smoke: $DISTRO: 7 tray -version: FAIL: $*"; exit 1; }
say() { echo "smoke: $DISTRO: 7 tray -version: $*"; }
p=$(command -v snitch) || die "snitch does not resolve from PATH"
v=$(snitch -version) || die "snitch -version exited non-zero"
[ "$v" = "v$PKGVER" ] || die "snitch -version answered '$v', expected 'v$PKGVER'"
say "resolved from PATH at $p; answers $v"
`

// smokeTrayHeadlessScript is assertion group 8 (5.3's tray exercise "as far
// as a headless container allows"): the INSTALLED tray binary - /usr/bin/snitch
// the deb just unpacked - against the pipeline-built stand-in, on a private
// session bus the wrapper owns, driven by the repo's own tray-check harness in
// its --headless pulse. The tray is a per-user program (at the desktop it is
// the operator, never root, and the harness refuses root itself), so the
// sibling runs it as a plain user like the desktop would; the harness's own
// step lines are the evidence, its exit code the verdict.
const smokeTrayHeadlessScript = `#!/usr/bin/env bash
set -uo pipefail
die() { echo "smoke: $DISTRO: 8 tray headless: FAIL: $*"; exit 1; }
say() { echo "smoke: $DISTRO: 8 tray headless: $*"; }
id -u tray >/dev/null 2>&1 || useradd -m tray || die "the tray user could not be created"
# dbus-run-session brings up a private bus for the harness alone; the installed
# tray reaches it through the session address, busctl (the systemd package's)
# through the same, and the stand-in serves its socket in the harness's own
# temp dir - nothing of this touches the system bus or the host.
if su - tray -c 'exec dbus-run-session -- bash /smoke/tray-check.sh --bin /usr/bin/snitch --fake /smoke/fakedaemon --headless'; then
	say "the installed tray registered its item, presented its states, and exited 0 under SIGTERM"
else
	rc=$?
	die "the headless tray exercise exited $rc (the A-numbered step lines above carry the evidence)"
fi
`

// smokeBootSettingScript is assertion group 9 (lsm-activation 5.3, R7.11, R8.4):
// verifies the laid boot-setting drop-in and helper modes, Group 2's no-GRUB
// manual instruction with DPKG_ROOT empty, the helper's decision table via
// fixture directories, stub-driven postinst configure (working and failing),
// dpkg -r (helper gone, conffile survives and is inert), dpkg -P (conffile
// gone), and the autostart: both systemd units enabled after the install
// (postinst, amended 2026-11-28), disabled again by prerm on dpkg -r, and
// still not enabled after purge.
const smokeBootSettingScript = `#!/usr/bin/env bash
set -euo pipefail
die() { echo "smoke: $DISTRO: 9 boot setting: FAIL: $*"; exit 1; }
say() { echo "smoke: $DISTRO: 9 boot setting: $*"; }

# 1. Laid files and modes.
for spec in \
	"0644 /etc/default/grub.d/snitch-lsm.cfg" \
	"0755 /usr/lib/snitch/lsm-cmdline"
do
	want_mode=${spec%% *}
	path=${spec#* }
	[ -f "$path" ] || die "$path does not exist"
	owner=$(stat -c '%u:%g' "$path")
	[ "$owner" = "0:0" ] || die "$path owner is $owner, expected 0:0"
	mode=$(stat -c '%04a' "$path")
	[ "$mode" = "$want_mode" ] || die "$path mode is $mode, expected $want_mode"
done
[ -x /usr/lib/snitch/lsm-cmdline ] || die "/usr/lib/snitch/lsm-cmdline is not executable"

# 2. Group 2 dpkg -i output (no-GRUB manual line) and empty/unset DPKG_ROOT.
[ -z "${DPKG_ROOT:-}" ] || die "DPKG_ROOT is unexpectedly set (${DPKG_ROOT})"
[ -f /tmp/g2.dpkg_root ] || die "/tmp/g2.dpkg_root missing (group 2 did not record DPKG_ROOT)"
g2_root=$(cat /tmp/g2.dpkg_root)
[ -z "$g2_root" ] || die "DPKG_ROOT was non-empty during group 2 install ($g2_root)"
[ -f /tmp/g2.out ] || die "/tmp/g2.out missing (group 2 dpkg -i log absent)"
grep -qF "snitch: add to the kernel command line: " /tmp/g2.out || {
	cat /tmp/g2.out
	die "group 2 dpkg -i output missing no-GRUB manual line"
}

# Temp workspace and cleanup trap for fixtures, stubs, and /boot/grub.
fdir=$(mktemp -d /tmp/snitch-lsm-smoke.XXXXXX)
stubbin=$(mktemp -d /tmp/snitch-stubbin.XXXXXX)
stublog="$fdir/update-grub.calls"
created_boot_grub=0
cleanup() {
	rm -rf "$fdir" "$stubbin" /tmp/g9-remove.out /tmp/g9-purge.out
	if [ "$created_boot_grub" -eq 1 ]; then
		rm -rf /boot/grub
	fi
}
trap cleanup EXIT

# 3. Helper table cases inside the container via -l, -c, -k fixtures.
mkdir -p "$fdir/okboot" "$fdir/bad-missing-cfg" "$fdir/bad-no-bpflsm" "$fdir/bad-nokernel"
: > "$fdir/okboot/vmlinuz-6.8.0"
printf 'CONFIG_BPF_LSM=y\n' > "$fdir/okboot/config-6.8.0"
: > "$fdir/okboot/vmlinuz-7.3.4"
printf 'CONFIG_SECURITY=y\nCONFIG_BPF_LSM=y\n' > "$fdir/okboot/config-7.3.4"

: > "$fdir/bad-missing-cfg/vmlinuz-6.8.0"
printf 'CONFIG_BPF_LSM=y\n' > "$fdir/bad-missing-cfg/config-6.8.0"
: > "$fdir/bad-missing-cfg/vmlinuz-7.3.4"

: > "$fdir/bad-no-bpflsm/vmlinuz-6.8.0"
printf '# CONFIG_BPF_LSM is not set\n' > "$fdir/bad-no-bpflsm/config-6.8.0"

printf 'lockdown,apparmor\n' > "$fdir/lsm-nobpf"
printf 'lockdown,bpf\n' > "$fdir/lsm-bpf"
printf 'lockdown;bad\n' > "$fdir/lsm-bad"
printf 'quiet splash\n' > "$fdir/cmd-quiet"
printf 'quiet lsm=lockdown,bpf\n' > "$fdir/cmd-lsm"

assert_helper() {
	local label=$1 mode_flag=$2 want_exact=$3 want_sub=$4
	shift 4
	local out
	if [ -n "$mode_flag" ]; then
		out=$(/usr/lib/snitch/lsm-cmdline "$mode_flag" "$@") || die "helper ($label $mode_flag) exited non-zero"
	else
		out=$(/usr/lib/snitch/lsm-cmdline "$@") || die "helper ($label) exited non-zero"
	fi
	if [ "$want_exact" != "__ANY__" ] && [ "$out" != "$want_exact" ]; then
		die "helper ($label): got '$out', want '$want_exact'"
	fi
	if [ -n "$want_sub" ]; then
		case "$out" in
			*"$want_sub"*) ;;
			*) die "helper ($label): '$out' missing substring '$want_sub'" ;;
		esac
	fi
}

# admin (add & already-present)
assert_helper "admin add emit" "" "" "" -l "$fdir/lsm-nobpf" -c "$fdir/cmd-quiet" -k "$fdir/okboot" -- "lsm=lockdown,apparmor"
assert_helper "admin add explain" "--explain" "__ANY__" "add bpf to your own lsm=" -l "$fdir/lsm-nobpf" -c "$fdir/cmd-quiet" -k "$fdir/okboot" -- "lsm=lockdown,apparmor"
assert_helper "admin present emit" "" "" "" -l "$fdir/lsm-nobpf" -c "$fdir/cmd-quiet" -k "$fdir/okboot" -- 'quiet lsm="lockdown,bpf"'
assert_helper "admin present explain" "--explain" "__ANY__" "already in your lsm=" -l "$fdir/lsm-nobpf" -c "$fdir/cmd-quiet" -k "$fdir/okboot" -- 'quiet lsm="lockdown,bpf"'

# unreadable (missing & invalid char)
assert_helper "unreadable missing emit" "" "" "" -l "$fdir/missing-lsm" -c "$fdir/cmd-quiet" -k "$fdir/okboot" -- "quiet"
assert_helper "unreadable missing explain" "--explain" "__ANY__" "cannot read the active LSM list" -l "$fdir/missing-lsm" -c "$fdir/cmd-quiet" -k "$fdir/okboot" -- "quiet"
assert_helper "unreadable invalid emit" "" "" "" -l "$fdir/lsm-bad" -c "$fdir/cmd-quiet" -k "$fdir/okboot" -- "quiet"
assert_helper "unreadable invalid explain" "--explain" "__ANY__" "cannot read the active LSM list" -l "$fdir/lsm-bad" -c "$fdir/cmd-quiet" -k "$fdir/okboot" -- "quiet"

# default (bpf active without cmdline lsm=)
assert_helper "default emit" "" "" "" -l "$fdir/lsm-bpf" -c "$fdir/cmd-quiet" -k "$fdir/okboot" -- "quiet"
assert_helper "default explain" "--explain" "__ANY__" "already active by default" -l "$fdir/lsm-bpf" -c "$fdir/cmd-quiet" -k "$fdir/okboot" -- "quiet"

# unsupported (missing config, false / not set, no kernel)
assert_helper "unsupported missing-cfg emit" "" "" "" -l "$fdir/lsm-nobpf" -c "$fdir/cmd-quiet" -k "$fdir/bad-missing-cfg" -- "quiet"
assert_helper "unsupported missing-cfg explain" "--explain" "__ANY__" "vmlinuz-7.3.4 has missing config" -l "$fdir/lsm-nobpf" -c "$fdir/cmd-quiet" -k "$fdir/bad-missing-cfg" -- "quiet"
assert_helper "unsupported false emit" "" "" "" -l "$fdir/lsm-bpf" -c "$fdir/cmd-lsm" -k "$fdir/bad-no-bpflsm" -- "quiet"
assert_helper "unsupported false explain" "--explain" "__ANY__" "vmlinuz-6.8.0 lacks CONFIG_BPF_LSM=y" -l "$fdir/lsm-bpf" -c "$fdir/cmd-lsm" -k "$fdir/bad-no-bpflsm" -- "quiet"
assert_helper "unsupported no-kernel emit" "" "" "" -l "$fdir/lsm-nobpf" -c "$fdir/cmd-quiet" -k "$fdir/bad-nokernel" -- "quiet"
assert_helper "unsupported no-kernel explain" "--explain" "__ANY__" "no kernel found" -l "$fdir/lsm-nobpf" -c "$fdir/cmd-quiet" -k "$fdir/bad-nokernel" -- "quiet"

# ours & add
assert_helper "ours emit" "" "lsm=lockdown,bpf" "" -l "$fdir/lsm-bpf" -c "$fdir/cmd-lsm" -k "$fdir/okboot" -- "quiet"
assert_helper "ours explain" "--explain" "__ANY__" "kept lsm=lockdown,bpf" -l "$fdir/lsm-bpf" -c "$fdir/cmd-lsm" -k "$fdir/okboot" -- "quiet"
assert_helper "add emit" "" "lsm=lockdown,apparmor,bpf" "" -l "$fdir/lsm-nobpf" -c "$fdir/cmd-quiet" -k "$fdir/okboot" -- "quiet"
assert_helper "add explain" "--explain" "__ANY__" "configured next boot with lsm=lockdown,apparmor,bpf" -l "$fdir/lsm-nobpf" -c "$fdir/cmd-quiet" -k "$fdir/okboot" -- "quiet"

# --manual
assert_helper "manual readable" "--manual" "snitch: add to the kernel command line: lsm=lockdown,apparmor,bpf" "" -l "$fdir/lsm-nobpf" -c "$fdir/cmd-quiet" -k "$fdir/okboot" -- "quiet"
assert_helper "manual unreadable" "--manual" "snitch: add to the kernel command line: lsm=<your list>,bpf" "" -l "$fdir/missing-lsm" -c "$fdir/cmd-quiet" -k "$fdir/okboot" -- "quiet"

# 4. Autostart: the install enabled both units (never one without the other).
check_units_not_enabled() {
	local phase=$1 u st
	for u in snitchd.service snitchd-trial-boot.service; do
		st=$(systemctl is-enabled "$u" 2>/dev/null || true)
		[ "$st" != "enabled" ] || die "$phase: $u is enabled (expected disabled)"
	done
}
for u in snitchd.service snitchd-trial-boot.service; do
	st=$(systemctl is-enabled "$u" 2>/dev/null || true)
	[ "$st" = "enabled" ] || die "after install: $u is '$st' (expected enabled)"
done
grep -qF "snitch: enabled snitchd.service and snitchd-trial-boot.service" /tmp/g2.out ||
	die "group 2 dpkg -i output missing the autostart line"

# 5. Stub-driven postinst configure (working and failing update-grub).
if [ ! -d /boot/grub ]; then
	mkdir -p /boot/grub
	created_boot_grub=1
fi
write_stub() {
	local code=$1
	cat > "$stubbin/update-grub" <<STUB
#!/bin/sh
printf 'called\n' >> "$stublog"
exit $code
STUB
	chmod 0755 "$stubbin/update-grub"
}

write_stub 0
: > "$stublog"
PATH="$stubbin:$PATH" /var/lib/dpkg/info/snitch.postinst configure >/dev/null 2>&1 || die "postinst configure failed with working update-grub stub"
calls=$(wc -l < "$stublog")
[ "$calls" -eq 1 ] || die "postinst configure called stub $calls times, expected 1"

write_stub 1
: > "$stublog"
postinst_fail_out=$(PATH="$stubbin:$PATH" /var/lib/dpkg/info/snitch.postinst configure 2>&1) || die "postinst configure failed when update-grub exited 1"
calls=$(wc -l < "$stublog")
[ "$calls" -eq 1 ] || die "postinst configure (failing stub) called stub $calls times, expected 1"
echo "$postinst_fail_out" | grep -qF "snitch: update-grub failed" || {
	echo "$postinst_fail_out"
	die "postinst configure did not report update-grub failure"
}

# 6. dpkg -r snitch: working stub called, helper gone, drop-in survives and is inert.
write_stub 0
: > "$stublog"
PATH="$stubbin:$PATH" dpkg -r snitch >/tmp/g9-remove.out 2>&1 || {
	rc=$?
	cat /tmp/g9-remove.out
	die "dpkg -r snitch exited $rc"
}
calls=$(wc -l < "$stublog")
[ "$calls" -eq 1 ] || die "dpkg -r snitch called update-grub stub $calls times, expected 1"
[ ! -e /usr/lib/snitch/lsm-cmdline ] || die "/usr/lib/snitch/lsm-cmdline still exists after dpkg -r"
[ -f /etc/default/grub.d/snitch-lsm.cfg ] || die "/etc/default/grub.d/snitch-lsm.cfg missing after dpkg -r"
grub_after=$(
	GRUB_CMDLINE_LINUX="root=UUID=abc"
	GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"
	. /etc/default/grub.d/snitch-lsm.cfg
	printf '%s' "$GRUB_CMDLINE_LINUX_DEFAULT"
)
[ "$grub_after" = "quiet splash" ] || die "drop-in modified GRUB_CMDLINE_LINUX_DEFAULT after remove: '$grub_after'"
check_units_not_enabled "after remove"

# 7. dpkg -P snitch: drop-in gone, stub called, units still not enabled.
: > "$stublog"
PATH="$stubbin:$PATH" dpkg -P snitch >/tmp/g9-purge.out 2>&1 || {
	rc=$?
	cat /tmp/g9-purge.out
	die "dpkg -P snitch exited $rc"
}
calls=$(wc -l < "$stublog")
[ "$calls" -eq 1 ] || die "dpkg -P snitch called update-grub stub $calls times, expected 1"
[ ! -e /etc/default/grub.d/snitch-lsm.cfg ] || die "/etc/default/grub.d/snitch-lsm.cfg still exists after dpkg -P"
check_units_not_enabled "after purge"

say "files/modes, no-GRUB install line (DPKG_ROOT empty), helper table, stub postinst, remove (inert drop-in), purge, and autostart enabled on install / disabled on remove all verified"
`

// smokeBaseAloneScript is assertion group 11 (desktop-split task 1.3,
// requirements 1.3, 1.4, 11.2): the base package alone. Before anything is
// installed, the package manager's own answer to "what would an install of
// the base with recommended packages pull in on a host that has nothing?" -
// apt's simulation, resolved against an empty status file so the sibling's
// boot state cannot hide a recommendation already satisfied - must name no
// session bus, desktop or graphical library, by the design's four name
// patterns; the same simulation over the released 1.2.0 package, which
// recommended a session bus, must name one, or the scan is blind. Then the base is installed as the other groups install
// it: no desktop file in its list, none of its files in the two directories a
// launcher or an autostart entry lives in, and the terminal client and the
// daemon's own verbs answering against the stand-in daemon with only the base
// on disk. The group purges what it installed: group 12 starts from none.
const smokeBaseAloneScript = `#!/usr/bin/env bash
set -uo pipefail
die() { echo "smoke: $DISTRO: 11 base alone: FAIL: $*"; exit 1; }
say() { echo "smoke: $DISTRO: 11 base alone: $*"; }

# The group begins where group 9's purge left the sibling: no package.
dpkg -s snitch >/dev/null 2>&1 && die "snitch is installed at the start of the group (the purge before it did not happen)"

# 1. What an install of the base with recommended packages would pull in on
# a host with nothing installed (the simulation reads an empty status file:
# the sibling's own database already holds the session bus its boot
# installed, which would satisfy an old recommendation and hide it). apt
# returns before anything is downloaded or run; stdin is closed because this
# script itself arrives on stdin.
apt-get install --simulate --assume-yes --install-recommends -o Dir::State::status=/dev/null /deb.deb </dev/null >/tmp/g11.apt.new 2>&1 \
	|| die "apt's simulation of the base exited $? (are apt's package lists there? the sibling's boot runs apt-get update)"
# would_install lists, by name, the packages a simulation would install.
would_install() { awk '$1 == "Inst" {print $2}' "$1" | sort; }
new=$(would_install /tmp/g11.apt.new)
# Two facts make the list worth reading: the base itself, from the staged
# file, and bpftool, the base's one recommendation - listed when recommends
# were resolved, missing when they were not.
for want in snitch bpftool; do
	printf '%s\n' "$new" | grep -qx "$want" || { cat /tmp/g11.apt.new; die "the simulation does not list $want: it did not resolve the base with its recommends"; }
done
# The design's four patterns, matched as parts of package names. libx also
# matches libxml2 or libxxhash0: a false alarm fails loud here, and nothing
# passes wrongly.
for pat in dbus libx libwayland plasma; do
	hit=$(printf '%s\n' "$new" | grep -- "$pat" || true)
	[ -z "$hit" ] || { cat /tmp/g11.apt.new; die "an install of the base with recommends would pull in: $(printf '%s' "$hit" | tr '\n' ' ')"; }
done
# The control: the same simulation over the released 1.2.0 package, which
# recommended a session bus. From nothing, apt must pull one in, so the list
# must name a dbus package - or the scan above is blind on this distro and
# passed for nothing.
apt-get install --simulate --assume-yes --install-recommends -o Dir::State::status=/dev/null /old.deb </dev/null >/tmp/g11.apt.old 2>&1 \
	|| die "apt's simulation of the released 1.2.0 package exited $?"
old=$(would_install /tmp/g11.apt.old)
printf '%s\n' "$old" | grep -q -- dbus || { cat /tmp/g11.apt.old; die "the scan is blind here: the simulation of 1.2.0 lists no dbus package"; }
say "apt's simulated install with recommends, on a host with nothing installed, pulls for the base: $(printf '%s' "$new" | tr '\n' ' ')"
say "apt's simulated install with recommends, on a host with nothing installed, pulled for 1.2.0: $(printf '%s' "$old" | tr '\n' ' ')"

# 2. The base alone, installed as the other groups install it.
dpkg -i /deb.deb </dev/null >/tmp/g11.out 2>&1 || { rc=$?; cat /tmp/g11.out; die "dpkg -i of the base alone exited $rc"; }
grep -q "Setting up snitch" /tmp/g11.out || { cat /tmp/g11.out; die "dpkg never set the package up"; }

# 3. No desktop file, read from both sides: the package's own list of what it
# laid (dpkg -L), and the two directories a launcher or an autostart entry
# lives in, on disk - every regular file there, whoever put it there, must
# belong to another package or to none.
listed=$(dpkg -L snitch 2>/dev/null) || die "dpkg -L knows nothing of snitch"
desktop=$(echo "$listed" | grep -E '^/etc/xdg(/|$)|^/usr/share/applications(/|$)|\.desktop$' || true)
[ -z "$desktop" ] || die "the base package lists a desktop file: $(printf '%s' "$desktop" | tr '\n' ' ')"
others=0
for dir in /etc/xdg /usr/share/applications; do
	[ -d "$dir" ] || continue
	while IFS= read -r -d '' f; do
		owners=$(dpkg -S "$f" 2>/dev/null | sed 's/:.*//' | tr -d ' ' || true)
		case ",$owners," in
			*,snitch,*) die "$f under $dir belongs to the base package" ;;
		esac
		others=$((others + 1))
	done < <(find "$dir" -type f -print0)
done
say "no desktop file: dpkg -L names nothing under /etc/xdg or /usr/share/applications and no .desktop file; the two directories hold $others regular file(s), none of the base package's"

# 4. The terminal client and the daemon's own verbs, with only the base on
# disk. The client talks to the stand-in the module built (the one group 8's
# tray talks to): it serves the daemon's API on a private socket and reads
# its commands from a fifo this shell holds open - its stdin would end at
# once otherwise. Both run as this shell (root), so the socket is
# root-owned and the client accepts it as the daemon's.
work=$(mktemp -d) || die "mktemp -d gave no private directory for the stand-in's socket"
sock="$work/api.sock"
mkfifo "$work/in"
exec 9<>"$work/in"
fake=""
cleanup() {
	[ -z "$fake" ] || kill "$fake" 2>/dev/null
	exec 9>&-
	rm -rf "$work" /tmp/g11.apt.new /tmp/g11.apt.old /tmp/g11.out /tmp/g11.status /tmp/g11.status.err /tmp/g11.default.err /tmp/g11.tui.err
}
trap cleanup EXIT
/smoke/fakedaemon -api "$sock" <&9 >"$work/fake.out" 2>"$work/fake.err" &
fake=$!
for _ in $(seq 1 50); do
	[ -S "$sock" ] && break
	sleep 0.1
done
[ -S "$sock" ] || { cat "$work/fake.err"; die "the stand-in never served $sock"; }

# is_status checks one answer of snitch status against docs/tui.md's
# contract: a JSON object whose text, class and tooltip are strings, in the
# class named. No JSON parser ships in the sibling, so the keys are looked
# for as text.
is_status() { # is_status <line> <class>
	local key
	case "$1" in \{*\}) ;; *) return 1 ;; esac
	for key in text class tooltip; do
		case "$1" in *"\"$key\":\""*) ;; *) return 1 ;; esac
	done
	case "$1" in *"\"class\":\"$2\""*) return 0 ;; esac
	return 1
}
status_is() { # status_is <socket> <class>: one line, and that line a status object of the class
	local line
	/usr/bin/snitch status -api "$1" </dev/null >/tmp/g11.status 2>/tmp/g11.status.err \
		|| { rc=$?; cat /tmp/g11.status.err; die "snitch status against $1 exited $rc"; }
	[ "$(wc -l < /tmp/g11.status)" -eq 1 ] || die "snitch status against $1 printed $(wc -l < /tmp/g11.status) lines, not one"
	line=$(cat /tmp/g11.status)
	is_status "$line" "$2" || die "snitch status against $1 answered '$line', not one status object of class $2"
}
# The monitor answer of a daemon that is up: class allow.
status_is "$sock" allow
# The control: a socket nobody serves answers class down, so the allow above
# came from the stand-in and not from somewhere else.
status_is "$work/absent.sock" down

# The one-shot verb, a real round trip through the daemon's protocol: it asks
# the stand-in for the state the stand-in is already in, so nothing changes
# even there, and prints the daemon's reply.
out=$(HOME=/root /usr/bin/snitch default allow -api "$sock" </dev/null 2>/tmp/g11.default.err) \
	|| { rc=$?; cat /tmp/g11.default.err; die "snitch default allow exited $rc against the stand-in"; }
[ -n "$out" ] || die "snitch default allow printed no reply"
# And its usage answer when it has no operand: exit 2 and the verb's own line.
HOME=/root /usr/bin/snitch default </dev/null >/dev/null 2>/tmp/g11.default.err
rc=$?
[ "$rc" -eq 2 ] || die "snitch default without an operand exited $rc, not 2"
case "$(cat /tmp/g11.default.err)" in
	"usage: snitch default "*) ;;
	*) cat /tmp/g11.default.err; die "snitch default without an operand did not answer with its usage" ;;
esac

# The terminal UI cannot render in a container without a terminal; what it
# can answer here is the refusal docs/tui.md promises for that case.
HOME=/root /usr/bin/snitch -api "$sock" </dev/null >/dev/null 2>/tmp/g11.tui.err
rc=$?
[ "$rc" -eq 1 ] && [ "$(cat /tmp/g11.tui.err)" = "snitch: stdin and stdout must be terminals" ] \
	|| { cat /tmp/g11.tui.err; die "the terminal UI without a terminal exited $rc with another answer"; }

# The daemon's own verbs: the installed build, and the installed sample.
v=$(/usr/local/sbin/snitchd -version) || die "snitchd -version exited $?"
[ "$v" = "v$PKGVER" ] || die "the installed daemon answers $v, expected v$PKGVER"
out=$(/usr/local/sbin/snitchd check -rules /etc/snitch/rules.toml 2>&1) || { rc=$?; echo "$out"; die "snitchd check exited $rc"; }

# 5. Back to no package, for group 12. (The closing say is the last command
# on purpose: a script exits with the status of its last command, and the
# check that dpkg knows nothing of snitch is a command that fails by design.)
dpkg -P snitch </dev/null >/dev/null 2>&1 || die "dpkg -P left the package behind"
dpkg -s snitch >/dev/null 2>&1 && die "snitch is still known to dpkg after the purge"
say "with only the base installed: snitch status answers allow against the stand-in and down against no socket; snitch default answers its daemon and its usage; the terminal UI its documented refusal; snitchd -version answers $v; snitchd check exits 0; purged again, dpkg knows nothing of snitch"
`

// smokeUpgradeScript is assertion group 12 (desktop-split task 1.3,
// requirements 1.5, 1.6): a host running the released 1.2.0 package, with the
// rules the deployment authored and its operator file in place, upgrades to
// the base under test with no other package present. The upgrade must succeed
// (installed, the database consistent), keep both files byte for byte, take
// 1.2.0's launcher entry away (it is snitch-kde's now), leave the boot
// setting alone, and restart a running daemon on the new version. The
// sibling has no BPF LSM, so its daemon can never be up when a postinst asks
// (group 5): the restart is proven the way group 9 proves update-grub - a
// stand-in systemctl first in PATH answers the running question and the
// restart, hands everything else to the real one, and its log must be
// exactly the three calls an upgrade makes - and the new version by the
// binary and the unit the restart would run. The group refuses a deb under
// test that does not sort above 1.2.0, so it can only ever pass as an
// upgrade. The group purges what it installed.
const smokeUpgradeScript = `#!/usr/bin/env bash
set -uo pipefail
die() { echo "smoke: $DISTRO: 12 upgrade from 1.2.0: FAIL: $*"; exit 1; }
say() { echo "smoke: $DISTRO: 12 upgrade from 1.2.0: $*"; }

# A host that runs the released 1.2.0 package: nothing of the split is
# installed yet, and the files the deployment owns are in place - the rules
# it authored (a valid rules file, as a deployed host has) and the operator
# file, root-owned 0644, naming on its first line the user besides root who
# may answer questions (scripts/setup.sh writes it so). dpkg never reads the
# operator file, so the account only has to exist; nobody is in every image.
dpkg -s snitch >/dev/null 2>&1 && die "snitch is installed at the start of the group (the purge before it did not happen)"
oldver=$(dpkg-deb -f /old.deb Version) || die "/old.deb is not a deb this dpkg can read"
# An upgrade, and only an upgrade: the deb under test must sort above the
# released package (gt implies unequal). A tag at or below 1.2.0 would have
# dpkg -i take the package to an older version - other steps than the ones
# requirement 1.6 asks about - so the group refuses it here, before it has
# written anything to the sibling.
dpkg --compare-versions "$PKGVER" gt "$oldver" || die "the deb under test is $PKGVER, not above the released $oldver: no upgrade to prove (tag above $oldver)"
install -d -m 0755 /etc/snitch
cat > /etc/snitch/rules.toml <<'AUTHORED'
# rules.toml - authored on this host by the deployment, never by the package.
[[program]]
name  = "backup"
paths = ["/usr/local/bin/backup"]

[[rule]]
program = "backup"
to      = "backup.example.internal"
proto   = "tcp"
port    = 443
verdict = "allow"
note    = "the backup job's repository, allowed by name"
AUTHORED
printf '%s\n' nobody > /etc/snitch/operator
chown root:root /etc/snitch/operator
chmod 0644 /etc/snitch/operator
(cd /etc/snitch && sha256sum rules.toml operator) > /tmp/g12.authored.sha

# 1. The released package over the authored rules, installed as group 1
# installs the base: dpkg asks about a conffile that predates the package,
# and the two options are the ones apt passes, so the authored file is kept
# and the shipped sample parked beside it. Then the state a deployed 1.2.0
# host is in: the launcher entry on disk, a session bus recommended, both
# units enabled at boot.
dpkg -i --force-confdef --force-confold /old.deb </dev/null >/tmp/g12.old.out 2>&1 \
	|| { rc=$?; cat /tmp/g12.old.out; die "dpkg -i of the released package exited $rc"; }
dpkg -s snitch > /tmp/g12.old.s 2>/dev/null || die "dpkg -s knows nothing of snitch after the 1.2.0 install"
grep -q "^Status: install ok installed" /tmp/g12.old.s || die "the released package did not reach install ok installed"
grep -qxF "Version: $oldver" /tmp/g12.old.s || die "the released package installed as a version other than $oldver"
grep -q "^Recommends: .*dbus" /tmp/g12.old.s || die "the released package recommends no session bus: not the package this group upgrades from"
[ -f /usr/share/applications/snitch-tray.desktop ] || die "the released package laid no launcher entry: not the state this group upgrades from"
(cd /etc/snitch && sha256sum -c /tmp/g12.authored.sha >/dev/null) || die "the released package's own install changed the authored files"
# units_state demands both units enabled (or not) at the moment the caller names.
units_state() { # units_state <enabled|not enabled> <moment>
	local u st
	for u in snitchd.service snitchd-trial-boot.service; do
		st=$(systemctl is-enabled "$u" 2>/dev/null)
		if [ "$1" = enabled ]; then
			[ "$st" = enabled ] || die "$u is '${st}' $2, expected enabled"
		else
			[ "$st" != enabled ] || die "$u is enabled $2, expected not enabled"
		fi
	done
}
units_state enabled "after the 1.2.0 install"

# 2. The upgrade itself, through a stand-in systemctl first in PATH. It
# answers the two questions that need a daemon that is up - is it running?
# yes, as on a deployed host; was the restart ordered? yes - and hands
# everything else to the real systemctl, so the reload is real. Its log is
# then the postinst's whole conversation with systemd during the upgrade.
# The two conffile options stand for what apt passes on every upgrade.
real_systemctl=$(command -v systemctl) || die "no systemctl on PATH: not the systemd sibling this group needs"
stubbin=$(mktemp -d) || die "mktemp -d gave no directory for the systemctl stand-in"
stublog="$stubbin/calls"
cat > "$stubbin/systemctl" <<STUB
#!/bin/sh
printf '%s\n' "\$*" >> "$stublog"
case "\$*" in
	"is-active --quiet snitchd.service") exit 0 ;;
	"try-restart snitchd.service") exit 0 ;;
esac
exec "$real_systemctl" "\$@"
STUB
chmod 0755 "$stubbin/systemctl"
PATH="$stubbin:$PATH" dpkg -i --force-confdef --force-confold /deb.deb </dev/null >/tmp/g12.up.out 2>&1 \
	|| { rc=$?; cat /tmp/g12.up.out; cat "$stublog"; die "dpkg -i of the base over $oldver exited $rc"; }

# 3. It succeeded alone: installed and configured at the new version, the
# whole database consistent, and no other package involved.
dpkg -s snitch > /tmp/g12.new.s 2>/dev/null || die "dpkg -s knows nothing of snitch after the upgrade"
grep -q "^Status: install ok installed" /tmp/g12.new.s || die "after the upgrade the status is not install ok installed (unmet dependencies?)"
grep -qxF "Version: $PKGVER" /tmp/g12.new.s || die "after the upgrade the version is not $PKGVER"
grep -qF "Unpacking snitch ($PKGVER) over ($oldver)" /tmp/g12.up.out || { cat /tmp/g12.up.out; die "dpkg did not replace $oldver by $PKGVER"; }
audit=$(dpkg --audit 2>&1) || { echo "$audit"; die "dpkg --audit exited non-zero after the upgrade"; }
[ -z "$audit" ] || { echo "$audit" | head -5; die "dpkg --audit reports a broken or half-configured package after the upgrade"; }
dpkg -s snitch-kde >/dev/null 2>&1 && die "snitch-kde is installed: the upgrade of the base needed another package"

# 4. What the operator wrote is still there, byte for byte.
(cd /etc/snitch && sha256sum -c /tmp/g12.authored.sha) || die "the upgrade rewrote the rules or the operator file"

# 5. A running daemon was restarted, and on the new version: the postinst's
# own line; exactly the three calls an upgrade may make - a stop, a start,
# an enable or a disable on this list would be a maintainer script touching
# the service state an operator set; and, as far as a sibling without the
# kernel hook can show it, the binary and the unit the restart would run are
# the new package's.
grep -qF "snitch: restarted snitchd.service to run the installed version" /tmp/g12.up.out \
	|| { cat /tmp/g12.up.out; cat "$stublog"; die "the postinst did not report the restart of the running daemon"; }
printf '%s\n' daemon-reload "is-active --quiet snitchd.service" "try-restart snitchd.service" | cmp -s - "$stublog" \
	|| { cat "$stublog"; die "the upgrade asked systemd for more or less than the reload, the running question and the restart"; }
for member in usr/local/sbin/snitchd usr/lib/systemd/system/snitchd.service; do
	dpkg-deb --fsys-tarfile /deb.deb | tar -xO "./$member" > /tmp/g12.member || die "the deb's $member could not be extracted"
	cmp -s "/$member" /tmp/g12.member || die "/$member is not the deb's member after the upgrade"
done
v=$(/usr/local/sbin/snitchd -version) || die "snitchd -version exited $?"
[ "$v" = "v$PKGVER" ] || die "the installed daemon answers $v, expected v$PKGVER"
units_state enabled "after the upgrade"

# 6. The launcher entry 1.2.0 shipped is gone - it is snitch-kde's now - and
# the base lists nothing of a desktop, read from the package's list and from
# the two directories themselves, as group 11 reads them.
[ ! -e /usr/share/applications/snitch-tray.desktop ] || die "the launcher entry of 1.2.0 is still on disk after the upgrade"
listed=$(dpkg -L snitch 2>/dev/null) || die "dpkg -L knows nothing of snitch after the upgrade"
desktop=$(echo "$listed" | grep -E '^/etc/xdg(/|$)|^/usr/share/applications(/|$)|\.desktop$' || true)
[ -z "$desktop" ] || die "the base lists a desktop file after the upgrade: $(printf '%s' "$desktop" | tr '\n' ' ')"
others=0
for dir in /etc/xdg /usr/share/applications; do
	[ -d "$dir" ] || continue
	while IFS= read -r -d '' f; do
		owners=$(dpkg -S "$f" 2>/dev/null | sed 's/:.*//' | tr -d ' ' || true)
		case ",$owners," in
			*,snitch,*) die "$f under $dir is the base package's after the upgrade" ;;
		esac
		others=$((others + 1))
	done < <(find "$dir" -type f -print0)
done

# 7. Back to no package for the groups after this one: purge takes the
# conffiles, the authored rules included (that is what a purge is); the
# operator file is the deployment's and stays, so it goes by hand. (The
# closing say is the last command on purpose: a script exits with the status
# of its last command, and several of these checks fail by design.)
dpkg -P snitch </dev/null >/tmp/g12.purge.out 2>&1 || { rc=$?; cat /tmp/g12.purge.out; die "dpkg -P exited $rc"; }
dpkg -s snitch >/dev/null 2>&1 && die "snitch is still known to dpkg after the purge"
[ ! -e /etc/snitch/rules.toml ] || die "the rules conffile survived the purge"
units_state "not enabled" "after the purge"
rm -f /etc/snitch/operator /etc/snitch/rules.toml.dpkg-dist /tmp/g12.authored.sha /tmp/g12.member
rmdir /etc/snitch 2>/dev/null || true
rm -rf "$stubbin"
say "upgrade $oldver to $PKGVER with no other package: install ok installed, dpkg --audit empty; rules and operator files byte-identical; the postinst asked for the restart of a daemon the stand-in reported running, and for nothing else; snitchd -version answers $v; the launcher entry is gone; both units enabled after the upgrade and not enabled after the purge"
`

// Smoke is the deb's in-container proof on one contract distro (R5.3): the
// same deb the release publishes, installed and driven inside the distro's
// own userspace, systemd as PID 1 included, every assertion group named in
// the log and every failure exiting non-zero naming its group. The deb comes
// from the module's own assembly - Smoke runs Deb inside, whose DistroProof
// gates it (clean tree, tag on HEAD) and whose forky-built binaries the proof
// checksummed, so the smoke can only ever exercise the one deb this commit
// and tag produce; the engine caches that whole chain, so a Deb that just
// ran (or just ran in another distro's smoke) is free. Not a +check: the
// answer is a verdict, but a verdict that runs minutes of containers per
// distro on every `dagger check` would make the eight-check lint contract a
// lie by performance - the smoke is invoked when a release asks for it.
func (c *Snitch) Smoke(
	ctx context.Context,
	// The repository root: the checkout Deb's guards assert and the assembly
	// consumes verbatim.
	// +defaultPath="/"
	source *dagger.Directory,
	// The distro whose smoke runs; selects the image pin for both the driver
	// and the sibling systemd container.
	distro Distro,
	// The release tag in its `v`-prefixed form (e.g. v0.4.0): Deb's contract,
	// and the version the fresh-install and PATH assertions compare against.
	version string,
	// The host docker daemon's unix socket (e.g. /var/run/docker.sock on the
	// GHA runner and on a docker-ce workstation). The sibling smoke containers
	// are real systemd containers; provisioning them through the host daemon is
	// the one way that runs identically in CI and locally.
	dockerSocket *dagger.Socket,
) error {
	if version == "" {
		fmt.Printf("smoke: %s: version: FAIL\n", distro)
		return fmt.Errorf("smoke: %s: version: the release tag is required (e.g. v0.4.0)", distro)
	}
	image, err := distroImage(distro)
	if err != nil {
		fmt.Printf("smoke: %s: distro: FAIL\n", distro)
		return fmt.Errorf("smoke: %s: %w", distro, err)
	}
	// The one deb this commit and tag can produce, from the same module the
	// release runs: DistroProof inside Deb refuses anything else, so the
	// smoke and the published asset cannot diverge (5.5's single-deb rule).
	deb, err := c.Deb(ctx, source, version)
	if err != nil {
		fmt.Printf("smoke: %s: deb: FAIL\n", distro)
		return fmt.Errorf("smoke: %s: deb: %w", distro, err)
	}
	fmt.Printf("smoke: %s: deb\n", distro)
	return c.smokeDistro(ctx, distro, image, deb, fakeDaemon(source), source.File("scripts/tray-check.sh"), version, dockerSocket)
}

// DebRelease is the release job's one command (ci-debs task 6.5, R5.5, the
// design's `dagger call deb-release` dispatch): the whole deb lane in one
// invocation - the proof, the assembly, the smoke on both contract distros
// (lintian inside each) - answering with the one artifact set the release
// publishes: the deb and its bare-filename sha256 sidecar. ONE Deb call
// produces the deb this invocation regards: its DistroProof gates the source
// (clean tree, tag on HEAD) and caches, and the same deb directory passes to
// both distros' smokes, so no invocation can ever mix binaries from two
// commits or two tags (5.5's single-published-deb rule holds inside the
// pipeline, not just across it). Not a +check, for the same reason as Deb
// itself: the answer is the artifact, the eight-check lint contract keeps
// its shape, and a release asks for this gate by name when it wants it.
func (c *Snitch) DebRelease(
	ctx context.Context,
	// The repository root: the checkout whose guards the proof asserts and
	// whose packaging inputs the assembly consumes verbatim.
	// +defaultPath="/"
	source *dagger.Directory,
	// The release tag in its `v`-prefixed form (e.g. v0.4.0): ReleaseBuild's
	// and Deb's contract - a tag on HEAD, no default, because a defaulted one
	// would defeat the guard behind it.
	version string,
	// The host docker daemon's unix socket (e.g. /var/run/docker.sock): the
	// smokes' siblings are real systemd containers provisioned through the
	// host daemon, identically in CI and locally.
	dockerSocket *dagger.Socket,
) (*dagger.Directory, error) {
	if version == "" {
		fmt.Println("deb-release: version: FAIL")
		return nil, fmt.Errorf("deb-release: version: the release tag is required (e.g. v0.4.0)")
	}
	// The one deb this invocation touches: Deb runs the proof inside (both
	// distros build, the lists agree or the assembly never starts), prints
	// the whole chain's own step lines, and returns the exact directory the
	// smokes below exercise and the caller exports.
	deb, err := c.Deb(ctx, source, version)
	if err != nil {
		fmt.Println("deb-release: deb: FAIL")
		return nil, fmt.Errorf("deb-release: deb: %w", err)
	}
	fmt.Println("deb-release: deb")
	// The tray exercise's props, built once for both smokes (the same cached
	// build either side would reach for).
	fake := fakeDaemon(source)
	trayCheck := source.File("scripts/tray-check.sh")
	// Both contract distros, the design's diagram order (ubuntu, then
	// forky). Each smoke prints its own group lines and PASS verdict; the
	// composite names the distro that failed and publishes nothing - the
	// caller's --output never runs at all.
	for _, distro := range []Distro{DistroUbuntu2604, DistroDebianForky} {
		image, err := distroImage(distro)
		if err != nil {
			fmt.Printf("deb-release: smoke %s: FAIL\n", distro)
			return nil, fmt.Errorf("deb-release: smoke %s: %w", distro, err)
		}
		if err := c.smokeDistro(ctx, distro, image, deb, fake, trayCheck, version, dockerSocket); err != nil {
			fmt.Printf("deb-release: smoke %s: FAIL\n", distro)
			return nil, fmt.Errorf("deb-release: smoke %s: %w", distro, err)
		}
		fmt.Printf("deb-release: smoke %s\n", distro)
	}
	fmt.Println("deb-release: PASS")
	// The deb and its sidecar, unchanged: the same directory Deb answered
	// with, so the release publishes what the smokes proved.
	return deb, nil
}

// smokeDistro runs one distro's smoke in the driver container: the socket
// probe, then the driver script (sibling boot, staging, the assertion
// groups), then the smoke log printed verbatim - the pass lines carry the
// run's own evidence (the preserved sha, the payload comparison, and later
// the trial-boot Result and the journal signature), succeed or fail.
func (c *Snitch) smokeDistro(
	ctx context.Context,
	distro Distro,
	image string,
	deb *dagger.Directory,
	fake *dagger.File,
	trayCheck *dagger.File,
	version string,
	dockerSocket *dagger.Socket,
) error {
	ctr := smokeContainer(distro, image, version, deb, fake, trayCheck, dockerSocket)

	// The socket probe: the daemon behind the argument must answer before any
	// of the smoke's work runs - a wrong socket is the smoke's infrastructure
	// error, named here, not a group failure.
	server, err := ctr.WithExec([]string{"docker", "version", "--format", "{{.Server.Version}}"}).Stdout(ctx)
	if err != nil {
		fmt.Printf("smoke: %s: docker socket: FAIL\n", distro)
		return fmt.Errorf("smoke: %s: docker socket: the daemon behind the argument did not answer: %w", distro, err)
	}
	fmt.Printf("smoke: %s: docker socket: daemon %s\n", distro, strings.TrimSpace(server))

	// The smoke itself. The driver script tees its whole transcript into
	// /smoke/smoke.log, so the run's evidence can be printed verbatim from
	// either path; on failure the failing group's own line is in it.
	ctr = ctr.WithExec([]string{"bash", "/smoke/run.sh"})
	if err := c.smokeLog(ctx, ctr, distro); err != nil {
		return err
	}
	fmt.Printf("smoke: %s: PASS\n", distro)
	return nil
}

// smokeLog syncs the smoke exec and prints the transcript the driver left
// behind, wrapping the engine's error on failure (the transcript names the
// failing group; the engine error carries the exit).
func (c *Snitch) smokeLog(ctx context.Context, ctr *dagger.Container, distro Distro) error {
	if _, err := ctr.Sync(ctx); err != nil {
		if log, lerr := ctr.File("/smoke/smoke.log").Contents(ctx); lerr == nil {
			fmt.Print(log)
		}
		fmt.Printf("smoke: %s: FAIL\n", distro)
		return fmt.Errorf("smoke: %s: the smoke run exited non-zero: %w", distro, err)
	}
	if log, lerr := ctr.File("/smoke/smoke.log").Contents(ctx); lerr == nil {
		fmt.Print(log)
	} else {
		fmt.Printf("smoke: %s: FAIL\n", distro)
		return fmt.Errorf("smoke: %s: the smoke transcript was not written: %w", distro, lerr)
	}
	return nil
}

// smokeContainer is the driver environment: the distro's own base image (the
// driver IS the distro - its apt, its tar, its diffutils - and lintian runs
// here for the same reason, R5.4's per-distro policy tags judged by the
// distro's own lintian), the TLS trust store and curl for the downloads
// (the pinned static docker CLI, sha-verified exactly like the go tarball:
// the CLI is a transport to the host daemon, pinned per version because it is
// not the distro under test - the driver's docker.sock talks to whatever
// daemon the host provides; and, fetched by the driver script at smoke time,
// the released 1.2.0 package the upgrade group starts from, whose URL and
// digest arrive as OLDDEB_URL and OLDDEB_SHA256 from pins.go). The deb mounts
// under /deb together with the group scripts, and the socket mounts where the
// docker CLI expects it. The driver runs as root on purpose: it reads no git
// (no guards run here - Deb's proof already ran), so the runner-uid pattern
// has nothing to own.
func smokeContainer(distro Distro, image, version string, deb *dagger.Directory, fake *dagger.File, trayCheck *dagger.File, dockerSocket *dagger.Socket) *dagger.Container {
	return dag.Container().
		From(image).
		WithExec([]string{"apt-get", "update"}).
		WithExec([]string{"apt-get", "install", "-y", "--no-install-recommends", aptCaCertificates, aptCurl, aptLintian}).
		WithExec([]string{"sh", "-c",
			"curl -fsSL -o /tmp/docker.tgz " + dockerCLIURL + " && " +
				"echo '" + dockerCLISHA256 + "  /tmp/docker.tgz' | sha256sum -c - && " +
				"tar -C /usr/local/bin --strip-components=1 -xzf /tmp/docker.tgz docker/docker && " +
				"rm /tmp/docker.tgz && docker --version"}).
		WithEnvVariable("DISTRO", string(distro)).
		WithEnvVariable("IMAGE", image).
		WithEnvVariable("DEBFILE", "snitch_"+strings.TrimPrefix(version, "v")+"_amd64.deb").
		WithEnvVariable("PKGVER", strings.TrimPrefix(version, "v")).
		WithEnvVariable("OLDDEB_URL", oldDebURL).
		WithEnvVariable("OLDDEB_SHA256", oldDebSHA256).
		WithEnvVariable("DOCKER_HOST", "unix:///var/run/docker.sock").
		WithUnixSocket("/var/run/docker.sock", dockerSocket).
		WithMountedDirectory("/deb", deb).
		WithMountedFile("/smoke/fakedaemon", fake).
		WithMountedFile("/smoke/tray-check.sh", trayCheck).
		WithNewFile("/smoke/run.sh", smokeDriverScript).
		WithNewFile("/smoke/groups/1-conffile-keep.sh", smokeConffileKeepScript).
		WithNewFile("/smoke/groups/2-fresh-install.sh", smokeFreshInstallScript).
		WithNewFile("/smoke/groups/3-unit-verify.sh", smokeUnitVerifyScript).
		WithNewFile("/smoke/groups/4-trial-boot.sh", smokeTrialBootScript).
		WithNewFile("/smoke/groups/5-daemon-journal.sh", smokeDaemonJournalScript).
		WithNewFile("/smoke/groups/6-installed-check.sh", smokeInstalledCheckScript).
		WithNewFile("/smoke/groups/7-tray-version.sh", smokeTrayVersionScript).
		WithNewFile("/smoke/groups/8-tray-headless.sh", smokeTrayHeadlessScript).
		WithNewFile("/smoke/groups/9-boot-setting.sh", smokeBootSettingScript).
		WithNewFile("/smoke/groups/11-base-alone.sh", smokeBaseAloneScript).
		WithNewFile("/smoke/groups/12-upgrade.sh", smokeUpgradeScript)
}

// fakeDaemon builds the tray exercise's stand-in: the harness's own build
// line (`go build -o ... ./tools/fakedaemon`, the line tray-check.sh runs at
// the desktop) in the checks' pinned golang:1.26.8 container, whose Go caches
// the module already keeps warm. The binary is a pipeline tool and ships
// nowhere - never in the deb, never exported - it exists so the installed
// tray has something honest to talk to: the stand-in serves the daemon's API
// on a private socket and answers the commands the harness types at it.
func fakeDaemon(source *dagger.Directory) *dagger.File {
	return releaseBuildContainer(source).
		WithExec([]string{"go", "build", "-o", "/tmp/fakedaemon", "./tools/fakedaemon"}).
		File("/tmp/fakedaemon")
}
