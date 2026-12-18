# Handover · desktop-split · 2026-12-18

The terminal candidate is integrated on `main`. The host is running v1.3.0 in monitor
mode. Neither the installed daemon nor its rules were changed. The shared-row
fix is already in main. The Btrfs identity limitation is still open.

## Local verification

The terminal milestone passed the full Go race suite, vet, architecture caps,
Dagger lint-all and all 15 package smoke groups on Ubuntu 26.04 and Debian
Forky. Local snapshot fbb785e used an isolated v1.4.0 tag. The extracted
client read status from the installed v1.3.0 daemon. Lintian reported a
nonblocking native-package changelog filename warning. The three packages
and checksums are in the ignored local directory `dist/verification-fbb785e/`.
These are test builds. This host has the base package only.

## Before releasing v1.4.0

- Validate the candidate on the dev VM. Follow the [operator test gate](../docs/test-gate.md)
  on clean `main` inside tmux, using the previous release binary for comparison. The monitor run stops and restores the service,
  temporarily detaching enforcement. Record the restore and tunnel results.
- Run `scripts/split-check.sh plasma`, `scripts/split-check.sh hyprland-conf`
  and `scripts/split-check.sh hyprland-lua` for desktop-split 7.3 on Plasma and both Hyprland
  configurations. A real login is required for window placement, bindings
  and notifications. Use [the Hyprland guide](../docs/hyprland.md).
- Keep allow keys disabled until write-gate. Older daemons ignore `ttl`.
  Only send a temporary answer after checking the version on that connection.
- No release tag has been created in this repository. After the release,
  schedule location and charts separately. Tasks 6.14–6.16 remain gated.

## Historical records

### Handover — desktop-split, 2026-11-29 (end of session)

A clear handover for whoever continues. Read this section top to bottom; the sections below
it are the earlier handovers, kept for their records.

## 00. Update 2026-12-05

`v1.3.0` was tagged on 2026-11-29 (d51ef9b). Since then increment 5 of `desktop-split`
(tunnel transport counted apart, tasks 5.1 to 5.4) is implemented, reviewed and pushed:
`internal/tunnel` (carriers, routes), the daemon's marks and `tunnels:` status, the clients'
counting and marks, and the tray's question rule. 23 of 52 sub-tasks are ticked. The notes
at the end of `tasks.md` hold the wire format, every limit, the operator's ruling on the
question rule, the pending root runs and the queued follow-ups. Git rule from the operator
(2026-12-05): no branches or worktrees; commit into `main` and push; releases are tags.
Nothing of increment 5 has run against a real tunnel or as real root yet. Since its close
(2026-12-06): the review follow-ups and the root step `scripts/tunnel-check.sh` are pushed,
and `scripts/root-checks.sh` no longer goes on after Ctrl-C, no longer leaves the service
stopped on HUP or a closed output pipe, and never writes the kill switch (see the last note
in `tasks.md`). Run the root checks inside tmux over a remote session. Next: the operator's
root run, the shared-row fix, then increment 4 or 6 (6 needs the decision named in the notes).

## 0. Update, later on 2026-11-29 (read before the sections below)

Sections 3 and 4 below are done: the owners iterator is fixed (956a244, diagnostics 096ec6e),
the trace walk's disassembly was reviewed with nothing to change, task 3.4's root check is
written (c9af6fc), task 3.3 is closed (5ee2479; the round-2 decision in section 3 is
withdrawn, see its note in `tasks.md`), and the egress graph scrolls (c373ed3, reported by
the operator against 1.2.0). `main` is pushed. The operator's root run at c373ed3 PASSED (2.7 and 3.4 closed
on it; increments 1 to 3 are complete, 19 of 52 sub-tasks by the ticks in `tasks.md`; the "17 of 52" in section 2 below was one too many). The release note is drafted at
the top of "Release-day runbook" with what was confirmed. Next: increment 4.

## 1. Where things are

- Repository: `/home/mc/Source/snitch` on `chandali` (the workstation; hostname `chandali`,
  user `mc`). Branch `main`. The dev VM is `debb` (same user), its clone `~/Source/snitch`.
- `main` IS PUSHED: `origin/main` = local `main` at the commit this file is committed in
  (the operator asked for the push so the dev VM could run the root check). Nothing is
  tagged. Release tags are the operator's.
- The spec: `.kiro/specs/desktop-split/` (`spec.json`, `requirements.md`, `design.md`,
  `research.md`, `tasks.md`). `tasks.md` is the record of truth: every closed task carries a
  note under `## Implementation Notes` at its end (decisions, limits, what later tasks must
  know). Read the notes for a task before working near it.
- The working tree at the time of writing holds the UNCOMMITTED work of task 3.3 (see 3).
  Never reset it: treat it as "3.3, round 2 in flight".

## 2. Done, in one table

| Increment | Tasks | State |
|---|---|---|
| 1. Packages, `snitch api`, front-end guide, install docs | 1.1-1.8 | all closed; the deb lane green on both distributions |
| 2. Every connection names its program | 2.1-2.6 | closed; 2.7 (root check) written, BLOCKED: its first run found a verifier rejection (see 4) |
| 3. The process trace | 3.1, 3.2 | closed; 3.3 in flight (uncommitted); 3.4 not started |
| 4. The terminal question and the Hyprland package | 4.1-4.10 | not started |
| 5. Tunnel transport | 5.1-5.4 | not started |
| 6. Location and charts | 6.1-6.13 (6.14-6.16 gated) | not started |
| 7. Close-out | 7.1-7.3 | not started |

17 of 52 sub-tasks closed. Every closed task was implemented by one implementer subagent,
reviewed by an independent reviewer subagent (several needed two or three rounds), verified
by the controller with fresh evidence, passed the pipeline's whole lint set on its commit,
and only then ticked.

## 3. In flight at the time of writing: task 3.3 (the trace in the terminal UI and the tray)

- Round 1 was REJECTED by the review: the trace displaced the detail pane's `mode` line on
  the ground that the header repeats the mode, which is untrue at 80 columns (the header
  cuts the mode text; whole from 97): a traced row in a trial lost the deadline and time
  left. The controller's decision for round 2: the trace displaces the pane's `rule` line
  when no rule decided the row (it then reads only `(none)`), else the `mode` line; three
  new goldens; two more untrue sentences reworded; the absolutes audit rerun.
- The round-2 rework is DONE and sits uncommitted in the working tree, reported
  READY_FOR_REVIEW (its own gates green: race runs, the pinned golangci-lint, three new
  goldens `trace_overview`, `trace_cut`, `trace_ruled`, the 21 existing goldens
  byte-identical). It has NOT been reviewed in round 2 and not committed. To continue:
  `git status --short` and `git diff` show the work (files under `internal/ask`,
  `internal/tui`, `internal/tray`, `internal/sni`, `docs/tui.md`, `docs/tray.md`, three new
  goldens in `internal/tui/testdata`). Run the gate (section 6), then a FRESH review against
  task 3.3's text and the decision above (the round-1 reviewer's findings: the mode text is
  cut in the header at 80 columns; a line shortened inside a step does not show every step),
  then commit WITHOUT the tick, run the lint set, tick with a note. The implementer left one
  open choice: a ruled row with exactly one rule has a blank seventh line, where the trace
  could sit while the mode line stays.
- The task's boundary is widened in `tasks.md` (the tests beside the listed files,
  `docs/tui.md`, `docs/tray.md`; `internal/tray/notes.go` stands in for the listed
  `questions.go`: `noteQuestion` lives there).

## 4. THE URGENT ITEM: the owner iterator is rejected by the kernel's verifier

The operator ran the root check of task 2.7 on the dev VM (kernel 7.2.6+deb14) at 993cd79.
Everything pre-existing passed. The new step failed at what it exists for:

    snitchd: owners iterator unavailable: assign values: field OwnerOfFile: program
    owner_of_file: load program: permission denied: 10: (0f) r3 += r1: R3 pointer
    arithmetic on ptr_or_null_ prohibited, null-check it first

The daemon behaved as designed (one log line, the `owners` counters section unavailable
with the reason, nothing else touched, the daemon ended on its own). The defect is in
`bpf/owners.bpf.c` (task 2.1), which had never been loaded. Diagnosis, from
`llvm-objdump -d -r -j iter/task_file internal/bpf/owners_x86_bpfel.o`:

    0: r2 = *(u64 *)(r1 + 0x8)     ; ctx->task          1: if r2 == 0 goto exit
    2: r2 = *(u64 *)(r1 + 0x18)    ; ctx->file          3: if r2 == 0 goto exit
    5: r6 = *(u64 *)(r1 + 0x18)    ; ctx->file RELOADED: a fresh ptr_or_null the check
    ...                            ;   at 3 never refined
   10: r3 += r1                    ; R3 pointer arithmetic on ptr_or_null_  <- the verifier

The source reads `ctx->file` twice (in `if (!ctx->task || !ctx->file)` and in
`socket_of(ctx->file)`) and `ctx->task` likewise later; clang rematerialised the loads.
In an iterator context both fields are PTR_TO_BTF_ID_OR_NULL.

The fix (a follow-up to task 2.1, NOT yet made; queue it BEFORE 3.4 and before any further
kernel work):
1. In `owner_of_file`: load `ctx->task` and `ctx->file` ONCE into locals, null-check the
   locals, hide each from the optimizer after the check (`asm volatile("" : "+r"(task));`,
   the kernel's OPTIMIZER_HIDE_VAR idiom) and use only the locals afterwards.
2. Prove it in the disassembly of the regenerated object: each context field is loaded
   exactly once; the arithmetic happens only on registers derived from the checked loads.
   Regenerate with `scripts/bindings-regen.sh --docker --write`; `--docker --check` identical;
   the ABI tests (`internal/bpf/owners_abi_test.go`) stay green.
3. The real proof is a load: after the fix is committed and pushed, the operator runs the
   root check again (the command is in 5).
4. With it, two diagnostics so a next failure is legible: the daemon's one log line should
   print the verifier's FULL log on a load failure (cilium/ebpf's `VerifierError` carries
   `Log []string`; the run printed "(15 line(s) omitted)"); and when O1 fails the step
   should keep reading until two lookup passes ran, so the run also shows whether any cookie
   was parked at all.
5. OPEN, undetermined by the run: whether the cgroup egress hook (`count_egress`) counts
   loopback traffic on the VM. `owner_miss` read 0 and no row existed, but the step stopped
   at O1 before the second ten-second pass could book anything, so that is not evidence.
   `count_egress` filters nothing by device. The step's whole method (a same-host listener
   and a pre-daemon connection, both on loopback) depends on it; the evidence to add is the
   second client's own row (program python3, destination 127.0.0.1:PORT): `bytesSent` above
   zero means loopback egress is counted.
6. The trace walk in `bpf/snitch.bpf.c` (task 3.1) has NEVER been loaded either. It has the
   same shape of risk (it reads the hook's own task, a trusted pointer there, not an
   iterator context). Task 3.4 extends the root check for it: check its disassembly for the
   same pattern before asking the operator to run.

## 5. Waiting on the operator

- After the iterator fix is pushed: on the dev VM
  `cd ~/Source/snitch && git pull && sudo scripts/root-checks.sh --at <the fix's commit>`;
  paste the output into `## Implementation Notes` of `tasks.md` (2.7 stays `_Blocked:` until
  it passes). The first run's full result is recorded there.
- Later: the trace's root check (3.4); the host checks of 7.3 (chandali and a Hyprland
  host); a go for the inbound byte counter if it is wanted (6.14-6.16 stay blocked).
- Operator decisions on record (2026-11-28 and 29): the plan was approved as written after
  six review rounds; the inbound byte counter stays gated; the KDE autostart entry is a
  REGULAR FILE and `snitch-kde` ships no maintainer script.

## 6. How the work is run (binding; each rule came from a defect the plain checks missed)

- One sub-task per iteration: an implementer subagent (a fresh context, briefed with the
  task text, the spec sections, the boundary and the rules) reports a `## Status Report`;
  a FRESH reviewer subagent applies the `kiro-review` protocol to the real diff and returns
  a `## Review Verdict`; the controller gathers its own fresh evidence; commit WITHOUT the
  tick; run the pipeline's lint set on the commit; tick with a note. A REJECTED review goes
  back to the same implementer with the findings; a second rejection goes to a third round
  or a `kiro-debug` subagent.
- The protocols the subagents read are under `/tmp/opencode/desktop-split/`:
  `impl-protocol.md` and `review-protocol.md` (recreate them from this section if `/tmp`
  was cleared; they are not in the repository). A dispatch names the protocol file, the
  task, the boundary and the task-specific facts. Briefs state REQUIREMENTS and leave the
  details to the implementer, marked as overridable with evidence: twice a detail fixed by
  the controller's brief was the thing the review overturned (the naming order in 3.2, the
  pane line in 3.3).
- Runners, same directory: `lintclone.sh <sha> <log>` (the pipeline's whole lint set on one
  commit from a private clone: `dagger call lint-all`, fmt, go, shellcheck, actionlint,
  golangci, cppcheck and the bindings check; retries only on the engine's image-resolver
  timeout), `smoke2.sh <sha> <out> <log>` (the deb lane, `deb-release`, both distributions,
  under a scratch tag `v1.3.0-split` that is deleted afterwards: it must sort above 1.2.0
  for the upgrade group and above 1.3.0 for the KDE package's `Breaks`), `repro2.sh <out>
  <version>` (a second, cache-free assembly of the packages, compared byte for byte),
  `check_tasks.py` (the plan's numbering, `Depends` edges and requirement coverage), the
  private clone in `clone/`, the golangci cache, and the implementers' harness directories.
  Recreate them if lost: each is a short shell script described by this paragraph.
- The canonical gate for a Go change: `gofmt -l .` (nothing), `go vet ./...` and
  `go vet -tags root ./...`, `sh scripts/caps.sh` (functions <= 40 lines, files <= 300,
  cyclomatic <= 10, tests included), `go test -count=1 -race` on the touched packages, the
  whole tree `go test -count=1 ./...`, and golangci-lint from the pinned image (the command
  is in `impl-protocol.md` step 4). Kernel changes also: `scripts/bindings-regen.sh --docker
  --check` identical, the object compared by disassembly, and no line added before the
  verdict in `bpf/snitch.bpf.c`.
- Tests: a test never uses a fixed sleep as a wait for a condition; a test that starts
  goroutines is proven under load at `-cpu 1,2 -race` with a fuzzer running, AND shown to
  report a planted race (a "fix" of a test of task 2.3 once passed 40 of 40 because the
  handshake had blinded it).
- Added text (documents, the API reference, doc comments) is audited for absolutes the code
  does not guarantee (`always|never|at most|exactly|every|only`), and costs are stated as
  the code incurs them (tasks 3.2 and 3.3 each shipped untrue sentences).
- Commits: selective `git add` of the task's files, as
  `git -c user.name=marius -c user.email=wishinet@gmail.com commit`, message
  `feat(desktop-split): ... (task X.Y)`; `fix(...)`, `test(...)`, `docs(...)` for the
  others. Pushes only when the operator asks.
- Known flake, pre-existing: `internal/api TestEmitNeverBlocks` under load.

## 7. Queued small items (none blocks)

- For 7.1/7.2: a `TestMain` in `cmd/snitchd` that makes the iterator loader a failing stub
  for the whole package (today each test that reaches the job list swaps the stub itself);
  five pipeline comments still say "eight-check lint contract" (seven checks exist); the
  package doc of `internal/ask/question.go` lists neither `label.go` nor `trace.go`; the two
  "not loaded yet" comments in `bpf/snitch.bpf.c` once 3.4 passes.
- For 4.4 (the popup): a terminal must wrap `ask.Label` and every process name in
  `clean.Text`; the popup renders the trace through the shared rendering of 3.3.
- For 4.9 (the Hyprland package): it edits the pins that count packages and assets
  (`internal/lsm/release_test.go`, `debpkg_test.go`, `debkde_test.go`), adds smoke group 14,
  and the smoke's group count is then fifteen.

## Earlier handover: v1.0.0 shipped (2026-11-26), last updated 2026-11-28

State: everything is pushed, `main` = `origin/main` at 9b58507, working tree clean. CI green
on 9b58507 (lint + codeql). Tag `v1.0.0` released 2026-11-26 09:21Z: release run 45789808716 all
jobs green, including the deb lane's first-ever CI run; 8 assets published (snitchd,
snitch-linux-amd64, snitch, snitch-trial, two sha256, the deb + sha256). Release binaries are
`-buildmode=pie` (still static). c-hardening validated GO (all tasks [x] incl. the c1ca575
baseline run; root gates passed at 8300add on the dev VM).

## Next steps, in order

1. **Completed since v1.0.0: `tui`** (`.kiro/specs/tui/`, `docs/tui.md`). The unified Go binary
   `cmd/snitch` now implements the Bubble Tea v2 overview and egress graph, `snitch status`,
   `snitch default deny|allow [--keep]`, `snitch tray`, and `-version`, validated against `snitchd`
   in monitor mode on the dev VM (`scripts/tui-check.sh`: 6/6 passed). The legacy Python client,
   trial script, legacy systemd units, `ruff` CI/Dagger lane, and CodeQL Python lane have been
   retired. Note: `kde-tray` and `tui` are done (`popups-trace` is NOT done yet).
   Next in order:
   1. **`write-gate`** (mandatory before `popups-trace`; see `.kiro/specs/tui/requirements.md` and
      `.kiro/steering/roadmap.md`): the daemon currently authorises API writes by caller uid alone;
      loosening writes and `trial`/`keep` must require more than uid.
   2. **`popups-trace`**: alert popups (`snitch watch`, `snitch ask`) and `/proc`/kernel process trace.
2. **Resolved `/usr/bin/snitch` packaging collision**: the deb ships `/usr/bin/snitch` built from
   `./cmd/snitch`, which now serves both the TUI/verbs and `snitch tray` (matching
   `desktop/snitch-tray.desktop`). Any stale `~/.local/bin/snitch` from the legacy install can
   be removed on hosts migrating to the Go binary/deb.
3. **VM repo re-pin**: the hyperland worker VM repo may re-pin `snitchd`'s version+sha256 and
   add the deb pin per the runbook below.
4. **Watch**: `TestEmitNeverBlocks` (internal/api) flaked once on a loaded CI runner (5 ms vs
   the 1 ms bound); green on rerun. If it recurs, widen the bound or retry — not a code fix.
5. **Dependabot**: PR #3 closed, all 8 otel alerts in `.dagger/go.mod` dismissed as tolerable
   risk (CI-only module; engine v0.21.12 pins otel/log v0.16.0 via its replace rewrite).
   0 open alerts. A `dependabot.yml` ignore for `go.opentelemetry.io/*` in `/.dagger` would
   stop future reopening if desired.
6. **Open decisions (optional)**: none blocking. Agentic layer-7 features (per-agent
   policies, auto-baselining, popup triage) build on the tui port — roadmap.

## Done in c-hardening (spec `.kiro/specs/c-hardening/`, record `docs/c-hardening.md`)

Root gates passed 2026-11-26: `sudo scripts/root-checks.sh --at 8300add` on the VM, rc=0:
both programs load (dns_query 9420, dns_answer 62785 verified instructions), 58/58 corpus
entries (three short-L3 entries refused by the test run with EINVAL, accepted as `mayRefuse`),
parser/query/socket-join tests, a 75 s monitor run ending on its own, api-check 0 failed steps,
`counters` present with every contract counter 0, monitor mode throughout. Closed: 2.4, 3.5,
4.4, 5.4, 6.1–6.3, 8.3, 9.1 (everything except 1.2 and the group headers 1 and 8).

The first VM run (`--at f990624`) failed and found two defects, fixed in `8300add`:

- Six truncation entries predated 9.1's UDP-length check (a cut frame keeps the full UDP
  length and is rejected before `ST_SEEN`). DNS-header cuts now expect nothing counted; the
  question/record cuts shrink the UDP length (`cutDatagram`) so they still reach the parsers.
- `snitchd -api <path>` chmods the socket's directory to 0755; the script used `/tmp`, so the
  run turned the VM's `/tmp` into 0755 (fixed on the VM with `chmod 1777 /tmp`). The daemon now
  refuses a sticky or world-writable directory (`api off:`, mode untouched;
  `TestApiListenerRefusesSharedDir`, `examples/api.md`); `scripts/root-checks.sh` uses
  `/run/snitch-check/` and refuses to start when `/tmp` is not 1777. The deployed service is
  unaffected (`/run/snitch`, `RuntimeDirectory`).

Decisions on record (2026-11-25):

- **The compiler may run in CI as an observer**; artifacts never come from it (the bindings
  check; `.kiro/steering/tech.md`, "The compiler as observer").
- **deb dependencies: Suggests-only for KDE, one package** (no `snitch-tray` split):
  `packaging/control` has `Recommends: bpftool, default-dbus-session-bus | dbus-session-bus`,
  `Suggests: plasma-workspace, breeze-icon-theme`, no `Depends`; ci-debs R4.5 amended.
- **Req 6.3** amended: the tap rejects a UDP length beyond the packet (9.1); the nine
  remaining one-field exceptions are listed in `docs/c-hardening.md` "Known limits".
- **15 labels** max for rule names (9.2), **gofmt** job in lint.yml (9.3), fuzz leftovers
  (9.4). Still optional: the `internal/dns` reader's `malformed` counter is a plain uint64
  (make it atomic if it is ever served).
- **CodeQL**: c-cpp traced (`build-mode: manual`, an observation compile with the runner's
  clang and libbpf, no `-Werror`, output to `/dev/null`), go traced; 0 open code-scanning alerts.

Dependabot: grpc (1.79.3 -> 1.83.2, all high) and `golang.org/x/net` 0.60.0 fixed in
`.dagger/go.mod` (`3ef4f14`, `f15d84b`); only the 8 otel alerts above remain.

## Release-day runbook

Release note for `v1.3.0` (`desktop-split` increments 1 to 3; drafted 2026-11-29, final for
the tag the operator asked for the same day). Why 1.3.0: new packages
and features, no change a 1.2.0 user must act on except the tray package, and
`packaging/kde/control` declares `Breaks`/`Replaces: snitch (<< 1.3.0)`, so a tag below 1.3.0
would make `snitch-kde` refuse its own base (the smoke's scratch tag `v1.3.0-split` assumes
the same).

The base package `snitch` is now headless, and the KDE Plasma tray is its own package,
`snitch-kde`. `snitch` holds the daemon, the `snitch` command (terminal UI, one-shot verbs and
`snitch tray`) and the services; it recommends only `bpftool` and ships no desktop file, so a
server install pulls in no session bus, desktop or graphical library. `snitch-kde` ships the
tray's desktop entry twice: in `/etc/xdg/autostart/`, so Plasma and other XDG sessions start
the tray at login, and in `/usr/share/applications/` as the menu launcher. It needs `snitch` at
the same version and runs no maintainer script. New for everyone:
- **`snitch api`**: sends JSON request lines to the daemon and prints every reply; with
  `-follow` it keeps printing pushed events and state lines. `docs/frontends.md` is a guide
  for building your own tray or question front end on top of it, with a complete example
  script (`scripts/frontend-example.sh`, in the repository, not in the package).
- **Programs by path**: a program the rules file does not name is shown by its executable's
  path in the overview, the egress graph and the tray's questions, and its events carry the
  path also after the process has exited. No row is titled `unknown` any more: traffic no
  program could be found for is one row titled `unidentified` (it cannot be opened or blocked),
  and a row without a path shows `unidentified (<process name>)`. Rows for bytes of a
  connection a peer opened, or of a socket older than the daemon, are marked `[inbound]` and
  `[earlier]`. On the API the program name stays `unknown`; entries gain the optional `origin`
  and `comm` facts.
- **Process trace**: the overview's detail pane shows which processes started a connection,
  nearest first, on a `trace` line (`npm › /usr/bin/bash › /usr/bin/konsole`); the tray's
  question shows the chain of its event on a `Started by:` line. The API's entries and
  events gain `trace` and `traceCut`.
- **`snitch egress` scrolls**: a graph taller than the terminal no longer loses its lower
  programs and the key line (a defect of 1.2.0); the movement keys scroll it and a position
  line shows where you are.
- **Status**: `snitchd status` gains an `owners:` line (missed owner lookups, and whether the
  socket-owner lookup is loaded), and the API's `counters` gain `owner_miss` and an `owners`
  section.

Upgrading from 1.2.0:
- Upgrading `snitch` alone needs no other package and keeps `/etc/snitch/rules.toml`, the
  operator file and whether the services are enabled; a running daemon is restarted once.
- The tray's launcher entry leaves the base package and is removed from the menu by the
  upgrade. On Plasma, upgrade both in one step:
  `sudo apt install ./snitch_<version>_amd64.deb ./snitch-kde_<version>_all.deb`.
  The tray then also starts at every login for every user, which 1.2.0 never did. To keep it
  off for one account: `printf '[Desktop Entry]\nHidden=true\n' >
  ~/.config/autostart/snitch-tray.desktop`. A copy of the entry you made yourself in
  `~/.config/autostart/` overrides the package's, and no package touches it.
- `snitch` no longer recommends a D-Bus session bus. If apt installed one only for 1.2.0,
  `apt autoremove` may now offer to remove it; `snitch-kde` recommends it again.
- Release assets are now eight: `snitchd`, `snitch-linux-amd64`,
  `snitch_<version>_amd64.deb` and `snitch-kde_<version>_all.deb`, each with its `.sha256`.

Not in this release:
- The terminal question (`snitch watch` / `snitch ask`) and the Hyprland package
  `snitch-hyprland`; on Hyprland and other desktops, use the terminal client or the front-end
  guide (Hyprland can start `snitch tray` from `exec-once`, see `docs/tray.md`).
- Tunnel accounting: a VPN daemon's transport is still counted beside the apps' own traffic.
- Location (GeoIP), the world map and the bandwidth and protocol charts.
- `write-gate`: API writes are still authorised by user id alone, so any program running as
  the operator can add rules and start trials; `snitch api` does not change that.
- A path read from `/proc` is not checked against the executable the kernel saw, so an exec
  or a reused pid can show a wrong path for a program outside the rules file until its next
  lookup. Verdicts, configured names and counters are not affected.

CONFIRMED FOR THE TAG (2026-11-29): the operator's root run at c373ed3 on the dev VM passed
whole (recorded in `tasks.md`); `dagger call rugged --fuzz-duration 60s` exited 0 at 2d879c1;
the operator tried the egress graph's page keys on a real terminal with a build of `main`
("works now"). After c373ed3 the only non-document change is the linter's libbpf-dev pin in
`.dagger/` (forky moved to 1:1.8.0-1 the same day and the lint workflow's cppcheck step
failed at the install); it touches no shipped byte, so no second root run.

Release note for the next tag (`tui` + retiring the legacy frontend):
The Go `snitch` binary (`snitch-linux-amd64` and `/usr/bin/snitch` in the `.deb`) now provides
the Bubble Tea overview and egress TUI, `snitch status`, `snitch default deny|allow [--keep]`,
`snitch tray`, and `-version`. Breaking / scope notes for upgraders:
- **Removed assets**: the retired Python client script (`snitch`), the legacy trial script, their
  systemd units, and their CI lanes are removed; releases now publish 6 assets (`snitchd`,
  `snitchd.sha256`, `snitch-linux-amd64`, `snitch-linux-amd64.sha256`, the `.deb`, and its
  `.sha256`).
- **Missing popups (`popups-trace`)**: interactive alert popups (`snitch watch`, `snitch ask`),
  `baseline`, and `/proc`/kernel process traces (`x via y`) are absent in this release and
  return with `popups-trace`.
- **Write-authorisation gap (`write-gate`)**: the daemon API still authorises writes
  (`rule.add`, `rule.remove`, `trial`, `keep`, `unkeep`, `end`) by caller uid alone
  (`/etc/snitch/operator`), so any process running under the operator account can send writes;
  tightening loosening writes and `trial`/`keep` moves into the mandatory `write-gate` spec
  before `popups-trace`.

Release note from `c-hardening` (if tagging straight past v1.0.0): rule names have at most 15 labels (`snitchd check -rules /etc/snitch/rules.toml`), and an `-api` path inside a shared directory such as `/tmp` is refused.

Before tagging: `dagger call rugged --fuzz-duration 30s`, then
`sudo scripts/root-checks.sh --at <commit to tag>` on the dev VM. Push a `vX.Y.Z` tag →
`release.yml`: `checks` (lint.yml via workflow_call; linters, incl. the bindings check,
self-skip on tags) → `release-build` ∥ `deb` lanes → `publish` (six-file existence loop,
then the unchanged `gh` pattern; `contents: write` only there). SOURCE_DATE_EPOCH = the tag
commit's committer time. The deb lane's first CI run (~2.5–3 min warm, both distro smokes)
happens here. After publish: the VM repo deliberately re-pins `snitchd`'s sha256 and may add
the deb pin; unit copies in the VM repo are marked copies of this repo's.

## Working notes

- Root checks are batched: the agent has no sudo; the user runs `scripts/root-checks.sh` and
  pastes the output. The workstation has no BPF LSM (DNS root tests run there, LSM checks only
  on the VM).
- Workstation: clang 21.1.8 but libbpf-dev 1.6.3, so host `go generate` fails `snitch.bpf.c`;
  regenerate with `scripts/bindings-regen.sh --docker --write` (docker-ce 29.10.1, no sudo).
  `shellcheck` is not on the host PATH: `dagger call lint-all` runs it (~3 min).
- `.dagger/go.mod` toolchain floor is Go 1.27.4 (SDK-set); a fresh container's first module
  `go vet` needs `GOTOOLCHAIN=auto`.
- The module's smoke needs the `--docker-socket` endpoint (`docs/ci-debs.md`).
- Cosmetic: a stray literal tab in `.dagger/smoke.go:141` inside the smoke driver script.
