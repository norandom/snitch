# rugged: the pre-release suite, and why half of it cannot run in CI

See the [operator test gate](test-gate.md) for commands, evidence and recovery.

Situation: before a `v*` tag, the repo wants one command that proves the tree is releasable.
Complication: the proof has two halves, and only one of them fits in a hosted runner.
Question: what do you run, where, and what does each half actually prove?
Answer: `dagger call rugged --fuzz-duration 30s` for everything the pipeline can do, and
`sudo scripts/root-checks.sh --previous /usr/local/sbin/snitchd` on a real Linux host with the `bpf` LSM active
for the part that loads kernel programs. Run both, in that order, then tag.

## What rugged is

`rugged` is one Dagger call that runs two things back to back and stops at the first
failure, naming it:

1. `lint-all` — every pipeline check: fmt, go, shellcheck, actionlint, golangci,
   cppcheck, and the bindings check. The bindings check regenerates `internal/bpf/` with
   the pinned clang in the pinned forky image and compares byte for byte with the committed
   objects. The compiler only observes: nothing it produces is committed or shipped
   (see `docs/c-hardening.md`, "The bindings check").
2. `fuzz` — `scripts/fuzz.sh -t <duration>` over all six fuzz targets:
   `FuzzDecodeEvent` and the egress decoders (`cmd/snitchd`), `FuzzDecode` (`internal/dns`),
   `FuzzParse` + `FuzzLineReader` (`internal/api`), `FuzzParse` + `FuzzParseOverlay`
   (`internal/rules`). The ordinary `go test ./...` already runs each target's seeds as
   plain tests; rugged adds the mutation run.

```sh
dagger call rugged --fuzz-duration 30s
```

Neither part is gated in a workflow: no job calls `rugged` or `fuzz`, and the release chain
does not depend on them. They are the operator's pre-tag command, run on demand. A run is
never answered from the engine cache, so a green rugged always means "this tree, just now".

## What the pipeline cannot prove, and root-checks.sh

The daemon's decisions happen in BPF programs loaded into the host kernel. A hosted CI
runner is an unprivileged container: no `bpf` in the LSM list, no CAP_BPF, so
`BPF_PROG_TEST_RUN`, cgroup attach, and the monitor run are impossible there. That is why
the root half is a script the operator runs, by design:

```sh
stat -c %a /tmp                              # must be 1777; the script refuses otherwise
sudo scripts/root-checks.sh --previous /usr/local/sbin/snitchd
```

Run from clean `main` and verify the installed executable is the previous
release before starting. Passing its absolute path avoids creating a Git
worktree. Keep the checkout unchanged until the gate completes. The script

1. builds the daemon as your own user (not root),
2. runs the DNS tap root tests (`scripts/dns-progtest.sh`): both programs load and pass the
   verifier, and the hostile-input corpus (58 entries, each with a stated expected outcome)
   passes; then the tunnel root test (`scripts/tunnel-check.sh gotest`, desktop-split 5.1):
   `internal/tunnel`'s root-tagged test as root (a tun device of this network namespace is
   evidence of a tunnel carrier, one made in another namespace and passed in is not), and the
   interfaces it made in the host namespace are gone afterwards,
3. only where `bpf` is in the active LSM list (a dev VM, not a workstation): a bounded
   180 s monitor-mode run of the built daemon on a private socket under `/run/snitch-check`,
   with `scripts/api-check.sh` run against it as your user, including the `counters`
   assertion (both sections available, every contract counter zero), then
   `scripts/owners-check.sh` (desktop-split 5.4): the socket-owner iterator's first load, and
   a loopback listener's accepted socket and a connection older than the daemon, both named
   with their origin over the API, and then `scripts/tunnel-check.sh run` (desktop-split
   increment 5): the status's `tunnels` section; a synthetic tunnel the step makes and removes
   itself (a tun device and a route for the documentation prefix 198.51.100.0/24 only, so no
   packet of the session running the script is routed into it). The step waits until a process
   scan holds the device (the daemon knows a carrier only after one, every 10 s) and only then
   starts the flows: the holder's UDP must be marked transport while its DNS and STUN connects
   stay unmarked, and another program's routed flow inner via the device the kernel routes it
   through, every verdict as it was before the device existed. With an exit node that device is
   `tailscale0`, and that check then does not exercise the synthetic device (the output says
   so). Then the terminal UI's marks and the egress graph's transport line; Tailscale's tunnel
   when tailscaled holds `tailscale0` (a skip line without it, not a failure); the device and
   its route gone afterwards. Its `RESULT` line names every part it skipped or did not assert, and
   the T3.5 check when an exit node kept it off the synthetic device. `go test ./...`
   replays the owners and tunnel checks over hand-written API replies in the daemon's shapes
   (`scripts/*-check-fixtures`, `scripts/selftest_test.go`), without root; none was captured
   from a daemon.

It never enters enforce mode. If `snitchd.service` is active it is stopped for the run and
started again afterwards. The kill switch is never written: the run reads it at the start and
on the way out and prints both, with a line when it changed during the run, and leaves it as
it is (only the operator sets or clears it; no daemon the run starts writes it). An
interrupt, a TERM, a HUP (the terminal or the SSH session gone) or a PIPE (its output piped to
a reader that went away, as `| tee log` does when the session drops) ends the script after that
restore, once: further signals during it are ignored, and it needs no write to succeed. The one
way out nothing can cover is a SIGKILL of the script: snitchd.service then stays stopped until
`sudo systemctl start snitchd` or, with the unit enabled at boot as the package enables it, a
reboot (meanwhile the run's own monitor-mode daemon lives out its duration, and after it the
host has no daemon: fail-open, everything allowed). Over a remote session, run it
inside `tmux` (`tmux new -s root-checks`, then the command, `| tee` included if you want a log):
a dropped session then leaves the run going to its normal end and its own restore, and
`tmux attach -t root-checks` shows the output. tmux matters for a second reason: output on a
pipe or terminal that nobody reads (a stalled reader, a session frozen without dropping) makes
the script wait on its next write with the production service stopped, until the reader goes
away; the tmux server always reads its panes. One caveat: with logind's `KillUserProcesses=yes`
(not Debian's default) the tmux server ends with the session; the script's TERM handling then
still runs its restore.
On a host without an active BPF LSM it runs only the DNS tests and the tunnel root test. Exit 0 means every step
that ran passed.

`scripts/enforce-test.sh` stays the attended operator test, run only on explicit request;
nothing in the release path runs it.

## The release sequence

```sh
dagger call rugged --fuzz-duration 30s           # pipeline half, on any machine with the engine
sudo scripts/root-checks.sh --previous /usr/local/sbin/snitchd        # kernel half, on the dev VM
 git tag vX.Y.Z && git push origin vX.Y.Z        # then release.yml: checks, release-build + deb, publish
```

Push the tag only after both halves are green on the exact commit the tag points at.
