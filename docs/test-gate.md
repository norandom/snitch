# Snitch operator test gate

Run this before tagging a release. Record **PASS**, **FAIL** or **INCOMPLETE**
for each stage. A skipped check is incomplete. Keep the candidate revision,
package checksums and logs together so someone else can tell what was tested.

| Stage | Where | Evidence |
|---|---|---|
| Automated checks | Development checkout with Dagger | Successful `rugged` run for the candidate |
| Kernel and daemon | Linux dev VM with the BPF LSM active | Full root log, restoration and status |
| Desktop integration | Plasma and each supported Hyprland configuration for a desktop release | One checklist log per session, matching package versions |

Test the candidate directly on `main`. Releases use tags. Start with a clean
checkout and run `git pull --ff-only origin main` on `main` to pick up the
candidate. The kernel script builds the checkout. The desktop script checks
installed packages.

## 1. Identify the candidate and run the automated checks

Use Bash as your regular user. Start a persistent terminal before remote tests.

```bash
tmux new -s snitch-gate
```

Inside tmux, run the following from the checkout. Use the same shell for the
next stage. Logs stay outside the source tree.

```bash
cd ~/Source/snitch
umask 077
set -o pipefail
rev=$(git rev-parse HEAD)
logs="$HOME/snitch-gates/$(date -u +%Y%m%dT%H%M%SZ)-${rev:0:12}"
mkdir -p "$logs"
printf 'Logs in %s\n' "$logs"
{ hostname; uname -r; git rev-parse HEAD; git status --short; } | tee "$logs/tree.log"
dagger call rugged --fuzz-duration 30s 2>&1 | tee "$logs/rugged.log"
```

Stop on failure. This runs lint, binding verification and fuzzing. A previous
`lint-all` run alone does not include fuzzing. See [Rugged](rugged.md) for coverage.
For release sign-off, use a clean checkout of the intended commit. A dirty
tree can provide development evidence only.

## 2. Run the kernel gate on the dev VM

**The script stops an active snitchd service and temporarily detaches its
enforcement.** It runs the comparison daemons in monitor mode with separate
state and overlay paths. Use a test host where that interruption is acceptable.
Avoid an active trial or a concurrent deployment. Keep console access available.
This gate does not run `enforce-test.sh` or change the kill switch.

Check prerequisites and save the initial state. Go must be available under
sudo. For the event-loss comparison use the trusted executable from the
previous release. On the v1.4.0 test host this is the installed v1.3.0 daemon.
Run this stage before installing the candidate packages.

```bash
command -v go python3 curl ip timeout bpftool
sudo go version
stat -c %a /tmp
grep -w bpf /sys/kernel/security/lsm
previous=/usr/local/sbin/snitchd
"$previous" -version | tee "$logs/previous.log"
{ systemctl is-active snitchd.service; snitch status; } | tee "$logs/before.log"
```

Stop if a tool is missing, the previous version is wrong, `/tmp` is not mode
`1777`, or the active LSM list does not include `bpf`. The host needs BTF and
TUN support. For real Tailscale coverage, use a signed-in test host where
tailscaled owns `tailscale0`.

Use an absolute executable path with `--previous`. Omitting it, passing a
revision or using `--at` creates a temporary Git worktree. Leave the checkout
unchanged throughout the run.

Run the gate and capture both exit codes immediately. Allow several minutes.
If disconnected, reconnect with `tmux attach -t snitch-gate`.

```bash
(
  test -x "$previous" && test "$(git rev-parse HEAD)" = "$rev" &&
    test -z "$(git status --porcelain)" || exit 2
  sudo scripts/root-checks.sh --previous "$previous"
) 2>&1 | tee "$logs/root.log"
result=("${PIPESTATUS[@]}")
printf 'root-checks=%s tee=%s\n' "${result[@]}" | tee "$logs/exit.log"
grep -E '^(RESULT |== (tree|done|restore|3 SKIPPED)|!!!!)' "$logs/root.log"
{ systemctl is-active snitchd.service; snitch status; } | tee "$logs/after.log"
```

**Pass only if all of the following hold.**

- Both exit codes are zero. The log names the intended tree, includes
  `== done rc=0` and ends with a successful `== restore` report.
- DNS, tunnel root test, API, trace, event loss, owners and tunnel checks
  report `PASS`. The monitor run reports `RESULT monitor-run exit 0`.
  Inspect bracketed skips even on a passing tunnel line. Record exactly
  which coverage is missing. A skipped BPF stage cannot pass this gate.
- The service is back in its initial state, the daemon responds in the
  expected mode and the kill switch comparison is accounted for. Read the
  status text. The status command can exit zero even when the daemon is down.

If the service was active before and did not return, restore it immediately
with `sudo systemctl start snitchd.service`. Check `systemctl status snitchd.service`
and `snitch status`. Preserve the log and investigate any `!!!!` line, missing
restore, unreadable switch or unexpected change. Never clear the switch as
part of this test. After a failure, rerun the gate after fixing the cause.

## 3. Check installed desktop packages

Use matching candidate packages on each test host. Verify the SHA-256 files
in the package directory with `sha256sum -c *.deb.sha256`. Install the base
and the desktop package for that host using the [install guide](../README.md#install).
For Hyprland include the matching snippet from `/usr/share/snitch/hyprland/`
and start a new session. Check `/usr/bin/snitch -version` against the candidate.

Run as the logged-in user **without sudo**. From the repository root, select
the one mode for the current session. Repeat on the other hosts or sessions.

| Session | Bash assignment |
|---|---|
| KDE Plasma with `snitch-kde` | `mode=plasma` |
| Hyprland 0.53 with `snitch-hyprland` | `mode=hyprland-conf` |
| Hyprland 0.57 with `snitch-hyprland` | `mode=hyprland-lua` |

```bash
umask 077
log="$HOME/snitch-$mode-$(date -u +%Y%m%dT%H%M%SZ).log"
scripts/split-check.sh "$mode" 2>&1 | tee "$log"
result=("${PIPESTATUS[@]}")
printf 'split-check=%s tee=%s\n' "${result[@]}" | tee -a "$log"
```

This is an interactive checklist. Answer yes only after observing each
behaviour. Use a disposable test connection for a block answer. An answer
can write a real rule. Escape only defers it. Confirm the login tray on
Plasma. On Hyprland check automatic questions, Super+N, Super+Shift+N,
Waybar, and operation without a tray or notification server. Missing packages,
a version mismatch or unavailable sessions leave the gate incomplete.
Each completed session needs both exit codes zero and every prompt passed.

## 4. Report the result

Share the revision, dirty-tree status, host and kernel, package versions,
automated result, `RESULT` lines, `== done`, `== restore`, exit codes, desktop
results and any skips. Keep the full logs for diagnosis. Review them for
private addresses, paths and names before sharing. If a stage fails, include
its first error and the surrounding lines. Do not sign off a different
revision or count a container smoke run as an observed desktop session.
