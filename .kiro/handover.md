# Handover — desktop-split: increments 1 and 2 written, 3 half done (2026-11-29)

State: local `main` at 2faad5c is far ahead of `origin/main` (a6a3758). The spec
`desktop-split` (`.kiro/specs/desktop-split/`, 52 sub-tasks in 7 increments) is being
implemented through the kiro-impl loop: one implementer and one independent reviewer per
sub-task, the pipeline's whole lint set on every commit (from a private clone), a deb-lane
run for every packaging change, fresh evidence before every tick. 17 of 52 sub-tasks are
closed; nothing is pushed; pushes, tags and releases are the operator's.

## Waiting on the operator

- The root check of task 2.7, on the dev VM. The commits are NOT pushed, so the VM's
  clone lacks them: copy the bundle first. On chandali: `/tmp/opencode/desktop-split/
  desktop-split.bundle` (`git bundle create desktop-split.bundle origin/main..main`, sha256
  16646a52e86c8dd20940c470558d92df051771dc1d8b01e05d0e5297bd17c925; recreate it if /tmp
  was cleared). On the VM: `cd ~/Source/snitch && git fetch ~/desktop-split.bundle
  main:refs/heads/desktop-split && sudo scripts/root-checks.sh --at 993cd79`; paste the
  output into the Implementation Notes of
  `.kiro/specs/desktop-split/tasks.md`. On success it prints `RESULT owners-check PASS`
  after `O1 owners iterator loaded`, `O2` (a listener's accepted socket, `inbound`) and `O3`
  (a connection older than the daemon, `earlier`). This is the FIRST real load of the
  socket-owner kernel object (`bpf/owners.bpf.c`): everything proven so far is that it
  compiles under the pinned toolchain and that its relocations resolve.
- The trace walk in `bpf/snitch.bpf.c` (task 3.1) has never been loaded either; task 3.4
  extends the same script and will be a second run.
- Later: the host checks of 7.3 (chandali and a Hyprland host); a go for the inbound byte
  counter if it is wanted (tasks 6.14-6.16 stay blocked without it).

## desktop-split: done, decisions, next

- Done: increment 1 (tasks 1.1-1.8): the headless base `snitch` and the Plasma tray
  `snitch-kde` from one package table; the smoke proves the base alone, the upgrade from
  1.2.0, the KDE package and the front-end example; eight release assets from one list;
  `snitch api`, the front-end guide (`docs/frontends.md`), `scripts/frontend-example.sh`,
  the install docs. A release of increment 1 would be 1.3.0.
- Done: increment 2 except its root check (2.1-2.6): the socket-owner iterator (its own
  read-only kernel object, a ninth counter slot), the table's late binding of parked bytes
  with the origins inbound, earlier and unresolved, the daemon's ten-second owner lookup
  (inbound versus earlier is an exact join on the socket cookie through the kernel's socket
  diagnostics), a path on every event through a cache keyed by executable identity, and
  both clients naming a program by its configured name, its path, or `unidentified` with
  its process name: no row is titled `unknown`.
- Done: 3.1 and 3.2: the event record is 472 bytes with eight ancestor slots (the walk runs
  only inside the reserved record after the verdict; eight CO-RE reads per ancestor; the
  ring is 2 MiB) and the trace is served on the wire as two optional facts, each ancestor
  named by the executable identity the kernel read.
- Operator decisions on record (2026-11-28 and 29): the plan was approved as written after
  six review rounds; the inbound byte counter stays gated; the KDE autostart entry is a
  REGULAR FILE and `snitch-kde` ships no maintainer script.
- In progress: 3.3 (the trace in the terminal UI's detail pane and the tray's
  notification), then 3.4 (the trace's root-check step), then increment 4 (the terminal
  question: `snitch watch`, `snitch ask`, temporary rules, the Hyprland package).
- Controller notes: the scratch tag for lane runs is `v1.3.0-split` (above 1.2.0 for the
  upgrade group and above 1.3.0 for the KDE package's `Breaks`); the smoke's fetch of the
  1.2.0 deb is bounded and retried; the engine's image resolver times out now and then (the
  runners retry on that signature alone); the private clone and the controller's scripts
  live under `/tmp/opencode/desktop-split/` (recreate them from the notes if the machine
  reboots: they are not in the repository). Binding since this session: the pipeline's lint
  set on every commit (it caught an unchecked error task 1.6 had shipped); no test uses a
  fixed sleep as a wait; a goroutine test is proven under load at `-cpu 1,2 -race` and shown
  to report a planted race (a fix of a test of task 2.3 once passed 40 of 40 while blind);
  added text is audited for absolutes the code does not guarantee (task 3.2 shipped two).
- Open for the close-out (7.1, 7.2): a `TestMain` in `cmd/snitchd` with a failing loader
  stub; five pipeline comments still say "eight-check lint contract"; the package doc of
  `internal/ask/question.go` lists neither `label.go` nor `trace.go`.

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
