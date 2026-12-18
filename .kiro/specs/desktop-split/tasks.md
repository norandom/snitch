# Implementation Plan

## Current status · 2026-12-18

The installed release is v1.3.0. Increments 1–3 shipped. Increment 5 has code and
fixture tests, with live tunnel validation outstanding. Increment 4 passed the package checks for a local
v1.4.0 candidate. Publication and desktop login checks remain pending. See [the handover](../../handover.md) for release checks.
The dated implementation notes below are historical. The later location and
chart milestone stays separate from the terminal release.

Every task is a self-contained brief for an implementer without conversation context. Before
a task, read `.kiro/steering/tech.md`, `.kiro/steering/fail-safes.md`, the design sections the
task names (`.kiro/specs/desktop-split/design.md`) and `research.md` beside it (file and line
anchors). Conventions as in the earlier specs: delegates for OS seams, contracts with a
violation test each, `sh scripts/caps.sh` (functions at most 40 lines, files at most 300,
cyclomatic at most 10, tests included). A Go task is done when its "Done when" holds and
`gofmt -l`, `go vet` and `sh scripts/caps.sh` are clean for what it touched. `(P)` tasks touch
disjoint files; tasks in one Go package run one at a time. Several touched files sit at the
300-line cap (`overview.go`, `nav.go`, `feed.go`, `tree.go`, `cmd/snitchd/daemon.go`): each
call site there costs one line and the logic goes into the new files the design names; new
daemon jobs are registered through one new file, `cmd/snitchd/jobs_split.go`, which the first
task that needs it creates. Two more files sit just under the cap and are split, moving code
unchanged, by the first task that adds to them: `internal/api/types.go` (2.2) and
`cmd/snitch/pins_test.go` (4.4).

Rules for this spec:
- No task changes `decide()` or adds a statement before the verdict is fixed in
  `bpf/snitch.bpf.c`; no task edits the local-network lists, the rules file format, or
  `internal/api/auth.go`. No task sets `Status.WriteGate`.
- Kernel tasks (2.1, 3.1, 6.14) regenerate bindings with
  `scripts/bindings-regen.sh --docker --write`; no agent uses root. Loading a program is
  proven by the operator through `sudo scripts/root-checks.sh` (2.7, 3.4, 6.16), monitor mode only.
- Tasks 6.14–6.16 (the inbound byte counter) are **gated**: they start only after the
  operator's explicit go recorded in this file; without it they are closed as "not done" and
  requirement 10.1 is amended to sent bytes. Nothing else depends on them.
  Operator's decision (2026-11-28, when this plan was approved): no go for this release.
  The three tasks carry `_Blocked:` and 10.1 ships as sent bytes (the amendment is 7.1's).
- A task that links a new package into the `snitch` binary, or sends a new request type from
  a client package, updates the layer pins (`cmd/snitch/pins_test.go`, `imports_test.go`) in
  the same task, so `go test ./cmd/snitch` is green after every task.
- Increment 1 publishes `snitch` and `snitch-kde`; `snitch-hyprland` is built and published
  from increment 4 on, when the verbs its snippets start exist.
- Each increment documents what it ships in its own tasks; 7.1 is the final cross-check.
- `cmd/snitch/docs_test.go` requires every verb in the usage string and every key in the
  key table to appear in `docs/tui.md`: a task that adds a verb or a key adds its line to
  `docs/tui.md` in the same task (the file is in that task's boundary); the documentation
  tasks 4.10 and 6.13 add the prose around those lines.
- A new kernel source file is added to the cppcheck step in `.dagger/linters.go` by the task
  that creates it.
- A task that adds an optional wire fact or request adds its line to the front-end guide
  (`docs/frontends.md`, which 1.7 creates) in the same task, so 12.5 holds at every
  increment.
- A fact the design's monitoring section names is also a `snitchd status` line: the status
  record (`internal/status`) gains an optional key, omitted when empty, before `version`;
  its assertions go in a new `internal/status/status_split_test.go` (the existing test file
  is near the cap).
- On the wire a program outside the rules file stays `program: "unknown"` (older clients);
  `unidentified` is a label the clients show, defined once in `internal/ask`.
- Release notes (requirement 12.5's other half) are written at release time, which is no
  task here; the front-end guide's stability statement is 1.7.
- The major tasks are increments that release on their own, in order. Pushes, tags and
  releases are not part of any task; smoke runs use a local throwaway tag, deleted afterwards.
- Existing goldens are edited only where a task names the edit.

- [x] 1. Increment 1: the headless base, the KDE package and the open backend
- [x] 1.1 The base package without a desktop
  - The base package's metadata recommends only the kill-switch tool, suggests nothing of a
    desktop, and describes a headless backend with a terminal client; its tree and conffile
    list no longer contain the tray's launcher or autostart entry (this undoes the autostart
    half of commit `ff492b0`); maintainer scripts stay byte-identical
  - The conffile test and the payload table of the fresh-install smoke group follow
  - Done when: `go test ./internal/lsm` is green and the base tree built by the package
    function contains no file under `/etc/xdg` or `/usr/share/applications`
  - _Boundary: packaging/control, packaging/conffiles, .dagger/deb.go, .dagger/smoke.go (group 2 table), internal/lsm/scripts_test.go_
  - _Requirements: 1.1, 1.2, 1.5_
- [x] 1.2 The package function builds the base and the KDE package
  - One tree per package from one function, written so a third package is one more table
    entry: the KDE package holds the autostart entry and the launcher entry,
    depends on the base at the same literal version, recommends a session bus, suggests
    Plasma, and declares that it replaces the files the 1.2.0 base shipped; its autostart
    entry is a regular file and it has no maintainer script (operator's ruling 2026-11-28: a
    conffile survives remove, and one a script deleted is not restored on reinstall; see the
    design's amendment); each package has its own documentation directory, changelog,
    checksums and sidecar; same epoch and compression for both
  - Done when: two builds of the same commit give byte-identical files for both packages and
    `dpkg-deb -f` shows the relations above
  - _Boundary: .dagger/deb.go, packaging/kde/control, desktop/snitch-tray.desktop_
  - _Requirements: 1.6, 2.1, 2.3, 2.6, 11.1, 11.4_
- [x] 1.3 The smoke proves the base alone and the upgrade
  - New groups on both distributions: the base alone (no desktop file; a simulated `apt`
    install with recommended packages lists no session bus, desktop environment or graphical
    library; the terminal verbs answer against the stand-in daemon); upgrade from the
    released 1.2.0 package, fetched once and pinned by the sha256 of its release sidecar
    (succeeds with no other package, rules and operator file kept, daemon restarted on the
    new version)
  - Done when: `dagger call smoke` is green for both distributions with a local throwaway tag
  - _Boundary: .dagger/smoke.go (two new groups), .dagger/pins.go_
  - _Requirements: 1.3, 1.4, 1.6, 11.2_
- [x] 1.4 The smoke proves the KDE package; the checker runs per file
  - New group: files and modes; a per-user disabling entry in a home directory is untouched
    by install, upgrade and removal; installation against a base of another version is
    refused; removal takes the autostart away and leaves the base, its services and a running
    daemon; installing again brings the autostart entry back; the tray's headless
    exercise runs after this package's install
  - The package checker runs once per package file at the committed threshold
  - Done when: `dagger call smoke` is green for both distributions with a local throwaway tag
  - _Boundary: .dagger/smoke.go (KDE group, group 8, lintian step), packaging/kde/lintian-overrides, .dagger/deb.go (the install lines of the KDE overrides), internal/lsm/deb*_test.go (their pins)_
  - _Requirements: 2.2, 2.4, 2.5, 11.2, 11.3_
- [x] 1.5 The release publishes every package
  - The release job's asset list is derived from one list of packages and binaries with
    their sidecars and fails when one is missing
  - Done when: `dagger call actionlint` is green, and `dagger call deb-release` for a
    throwaway tag returns a directory holding the base and KDE packages with their sidecars
    (the two binaries and their sidecars are the unchanged `release-build` lane's output,
    which the publish job's list names beside them)
  - _Boundary: .github/workflows/release.yml, .dagger/smoke.go (DebRelease)_
  - _Requirements: 11.1_
- [x] 1.6 (P) The pass-through verb
  - `snitch api` sends the request lines given as arguments (or on standard input) to the
    daemon and prints every reply line; with a follow flag it stays connected and prints
    pushed lines until interrupted; it refuses a socket not owned by root, like the other
    one-shot verbs; exit 1 when the daemon is down; layer pins updated
  - Done when: against the stand-in daemon a status request prints one reply line and a
    subscribe with the follow flag prints an event the stand-in emits
  - _Boundary: cmd/snitch/apiverb.go, cmd/snitch/apiverb_test.go, cmd/snitch/main.go, cmd/snitch/main_test.go (its verb list), cmd/snitch/pins_test.go, docs/tui.md (verb line)_
  - _Requirements: 12.2_
- [x] 1.7 The front-end guide and its runnable example
  - `docs/frontends.md`: connect, read the state, subscribe, which events are questions (the
    policy in words), answer with a rule, find the operator, what a front end must never do,
    the daemon's last word, and the stability statement for documented facts
  - `scripts/frontend-example.sh`: a complete minimal front end using only the base package
    (shows the state, answers one question with a block rule); a smoke group runs it against
    the stand-in daemon with only the base installed
  - A test asserts every request type the pinned allowlist grants a front-end package is
    described in the guide
  - Done when: that test and the new smoke group are green
  - _Boundary: docs/frontends.md, scripts/frontend-example.sh, .dagger/smoke.go (example group), cmd/snitch/guide_test.go_
  - _Depends: 1.3, 1.6_
  - _Requirements: 12.1, 12.2, 12.3, 12.4, 12.5_
- [x] 1.8 Install documentation
  - README: headless install, the package to add for Plasma, that the Hyprland package
    follows, other desktops use the terminal client and the front-end guide; `docs/tray.md`,
    `docs/ci-debs.md` and the steering files state the package split
  - Done when: the README's install section names the packages and links the guide
  - _Boundary: README.md, docs/tray.md, docs/tui.md (the exit-codes row of `api`), docs/ci-debs.md, docs/development.md, .kiro/steering/*.md, CLAUDE.md, .dagger/pins.go and .dagger/smoke.go (comments only: the stale "six assets", "one deb" and "ten groups" wording)_
  - _Depends: 1.7_
  - _Requirements: 11.5, 12.6_

- [x] 2. Increment 2: every connection names its program
- [x] 2.1 The socket-owner iterator and its miss counter
  - A separate read-only kernel object that walks tasks' open files and emits, for each
    socket, its cookie and its owner's process id and executable identity; record layout
    pinned by size and offset contracts
  - The main program's counter set grows by one (owner misses): the count contract, the
    daemon's counter name table and the bindings change together; the slot lands after the
    four contract slots (index 8), so the daemon stops splitting the section by position
    and names every index
  - Done when: `dagger call bindings` reports no difference, the layout test for the new
    record is green, and `go test ./cmd/snitchd ./internal/bpf` is green with nine counters
  - _Boundary: bpf/owners.bpf.c, bpf/snitch.bpf.c (counter enum only), bpf/contract.h, .dagger/linters.go (cppcheck list), internal/bpf/gen.go, internal/bpf (generated), internal/bpf/abi_test.go, cmd/snitchd/counters.go (name table, positional split), .github/workflows/codeql.yml (the traced observation compile names every BPF program), docs/ci-debs.md and docs/c-hardening.md (the counts and the "both programs" wording this task changes)_
  - _Requirements: 5.4_
- [x] 2.2 The table binds owners and stops saying unknown
  - Parked bytes can be bound to an owner after the fact, with an origin of `inbound` or
    `earlier`, served as an optional fact; bytes never bound stay in the entry they go to
    today (wire program `unknown`, no path, no address), now marked with the origin
    `unresolved`, which is what clients label `unidentified`; the wire program value is not
    renamed
  - The label `unidentified` is one exported constant in `internal/ask`, beside the existing
    unknown constant
  - An entry carries the process name of its last event as an optional fact (`comm`), with
    an example in the API document
  - Parked bytes age by owner lookups, not by sweeps: a cookie is booked to the unresolved
    entry by the second lookup that does not find it and survives the first (today two prune
    calls send it to `unknown`, sooner than the first 10-second lookup); the daemon counts
    the lookups on the table, so the table stays testable without the iterator
  - `internal/api/types.go` is near the 300-line cap: its reply-view types (rules summary,
    rule, program, observation, DNS status) move unchanged into a new
    `internal/api/views.go`, and the fact types this spec adds go into a new
    `internal/api/facts.go`
  - Done when: table tests show a parked cookie bound late keeps all its bytes under the
    owner, an entry carries its `comm`, a parked cookie survives one missed lookup and is
    booked by the second, and the status without the new facts is byte-identical to the
    golden
  - _Boundary: internal/api/table.go, internal/api/bytes.go, internal/api/types.go, internal/api/views.go, internal/api/facts.go, internal/ask/question.go (the constant), their tests, examples/api.md, docs/frontends.md (origin and comm lines)_
  - _Requirements: 5.3_
- [x] 2.3 The daemon resolves owners
  - While cookies are parked, at most every 10 seconds, the daemon runs the iterator, names
    each owner from the loaded programs or its path, and binds; a cookie two lookups did not
    find is counted in the daemon, and that count is served under the name `owner_miss` in
    the kernel counter section in place of the reserved slot's zero (2.1); a failed load of
    the iterator is logged once and the counters gain an `owners` section that reports it
    unavailable with the reason; an unavailable iterator is a lookup that found nothing, so
    parked bytes still become `unidentified` after two of them
  - `inbound` is told from `earlier` from the host's own socket table, read by the daemon at
    each lookup: an established TCP socket whose local port is one some socket listens on is
    inbound (the reply side of a connection a peer opened); every other socket found existed
    before the daemon started and is `earlier`
  - `snitchd status` prints the owner-miss count and whether the iterator is available
  - The daemon passes `api.UnknownProgram` with its path for an owner outside the rules file
    (never an empty program name); it runs the lookup pass whenever cookies are parked, in
    every mode where the sweeper runs, binding the cookies the iterator found first and then
    counting the misses; parked cookies therefore never pile up, with or without the iterator
  - Done when: with a stubbed iterator, tests show binding, the miss counter, the rate limit,
    `inbound` and `earlier` from a fixture socket table, and the unavailable state; parked
    cookies drain with the iterator unavailable (the table alone never ages them: since 2.2
    only this pass books a never-bound cookie, so without it the parked set would grow
    without bound); the status verb prints the new line
  - The API document's counter table gains the `owner_miss` row and the status type's comment names five egress counters
  - _Boundary: cmd/snitchd/owners.go, cmd/snitchd/owners_test.go, cmd/snitchd/counting.go, cmd/snitchd/counters.go, cmd/snitchd/api.go, cmd/snitchd/jobs_split.go, cmd/snitchd/daemon.go (one call), cmd/snitchd/follow.go, cmd/snitchd/ctl_status.go, internal/status/status.go, internal/status/status_split_test.go, internal/api/types.go, examples/api.md, docs/daemon.md, docs/frontends.md (fact line)_
  - _Depends: 2.1_
  - _Requirements: 5.3, 5.4_
- [x] 2.4 Every event carries a path
  - Every event of a program outside the rules file carries its path, from the kernel, the
    live process, or a new cache by executable identity; an event with no path at all keeps
    its process name (the kernel's existing no-executable counter already counts these);
    learned observations use the same naming
  - Done when: pump tests show the path from the cache for a process that has exited, and
    the learned file naming such a program by path
  - _Boundary: cmd/snitchd/pathcache.go, cmd/snitchd/events.go, cmd/snitchd/apievent.go, cmd/snitchd/learn.go, their tests_
  - _Requirements: 5.1_
- [x] 2.5 The terminal UI shows paths and the unidentified row
  - Overview and egress graph show a configured name or the executable path; an entry
    without a path shows `unidentified` with the entry's `comm` (its process name); inbound
    and earlier origins are marked; no row is titled `unknown`
  - Named golden edits: the overview and graph goldens that contain the `unknown` bucket
  - Done when: `go test ./internal/table ./internal/tui` is green with the updated goldens
  - _Boundary: internal/table/tree.go, internal/table/egress.go, internal/table/origin.go, internal/table/store.go (the store key carries the origin, so a program's inbound and earlier rows stay apart), internal/tui/origin.go, internal/tui/feed.go (one call), internal/tui/overview.go and graph.go (one call each: the places that title a row `unknown`), their tests, docs/tui.md (the `unidentified` row and the origin marks), goldens_
  - _Requirements: 5.2, 5.3_
- [x] 2.6 (P) The tray shows paths and the unidentified row
  - The tray's menu and questions name programs the same way
  - Done when: `go test ./internal/tray` is green with a path-named and an unidentified entry
  - _Boundary: internal/tray, internal/ask/label.go (the one naming rule, beside the label's constant; `table.Label` delegates to it), internal/table/origin.go (the delegation), their tests_
  - _Depends: 2.2, 2.5_
  - _Requirements: 5.2, 5.3_
- [x] 2.7 The owners root check on the dev VM, run by the operator
  - `scripts/root-checks.sh` gains a monitor-mode step: a listener answering a client and a
    connection opened before the daemon started; it asserts the owners iterator is loaded
    and, over the API, that both are named with their origin and no entry has an empty path
    without the `unidentified` marking
  - Done when: the operator's pasted run is recorded in the notes
  - _Boundary: scripts/root-checks.sh, scripts/owners-check.sh (the step's helper) with its replay fixtures, CLAUDE.md, docs/c-hardening.md, docs/rugged.md, docs/development.md (one line each: they describe the root checks' steps)_
  - _Requirements: 5.4, 11.7_

- [x] 3. Increment 3: the process trace
- [x] 3.1 The trace in the kernel event, decoded
  - The event record gains eight ancestor slots, a length and a cut flag; a bounded,
    lock-free walk fills them after the verdict is fixed and only for a reserved record; a
    failed read ends the walk; the ring buffer doubles; size and offset contracts updated;
    bindings regenerated
  - In the same task the daemon's exact-size decoder and its fuzz target follow the new
    size and expose the raw slots, so the daemon keeps decoding events
  - Done when: `dagger call bindings` reports no difference, the layout test pins 472 bytes,
    `go test ./cmd/snitchd` is green with decoder cases for 0, 3 and 8 slots and the cut
    flag, and the diff adds no line before the verdict assignment
  - _Boundary: bpf/snitch.bpf.c, bpf/contract.h, internal/bpf/gen.go, internal/bpf (generated), internal/bpf/abi_test.go, cmd/snitchd/decode.go, cmd/snitchd/decode_test.go, cmd/snitchd/fuzz_test.go_
  - _Requirements: 5.5, 6.1, 6.3, 6.5, 6.6_
- [x] 3.2 Name and serve the trace
  - Ancestors are named from the loaded programs and the path cache of 2.4; events and table
    entries serve the trace and the cut flag as optional facts; the API document gains the
    example
  - Done when: pump tests show a named three-level trace for an exited process, and events
    without a trace are byte-identical to today's golden
  - _Boundary: cmd/snitchd/trace.go, cmd/snitchd/apievent.go, internal/api/types.go, internal/api/table.go, examples/api.md, docs/frontends.md (fact line)_
  - _Depends: 2.4_
  - _Requirements: 6.1, 6.2, 6.4, 11.8_
- [x] 3.3 The trace in the terminal UI and the tray
  - One shared rendering (innermost first, a cut marker); the terminal UI shows it in the
    overview's existing detail pane for the selected row, rendered in a new file with a
    one-line hook in the overview; the tray puts it in the notification body
  - Done when: goldens for a three-level and a cut trace are green in both packages
  - _Boundary: internal/ask/trace.go, internal/tui/trace.go, internal/tui/overview.go (one call), internal/tray/questions.go, internal/sni/notify.go, their tests, docs/tui.md and docs/tray.md (the trace line in the detail pane and in the notification), goldens_
  - _Requirements: 6.4_
- [x] 3.4 The root check on the dev VM, run by the operator
  - The root check's step of 2.7 gains a loop of short-lived clients; it asserts over
    `scripts/tui-check.sh`'s screen that no row is titled `unknown`, a trace of at least
    three levels for an exited client, and prints the lost-event counter for the same load
    on the previous release and on this one
  - Done when: the operator's pasted run is recorded in the notes with the lost-event rate
    not above the previous release's
  - _Boundary: scripts/root-checks.sh, scripts/tui-check.sh_
  - _Depends: 2.5_
  - _Requirements: 5.4, 5.5, 6.2, 11.7_

- [x] 4. Increment 4: the terminal question and the Hyprland package
- [x] 4.1 Configuration keys for the question
  - The user configuration reads the terminal command as an argument list (no default: an
    unset terminal is the cannot-start case, and the shipped snippets pass one whose window
    class is `snitch-ask`), the temporary
    period (default 15 minutes), the snooze period (default 10 minutes) and the character
    set (auto or ascii); the question queue takes its snooze period as a parameter
  - Done when: configuration tests cover defaults, valid values and rejected values, and the
    tray's behaviour with the default snooze is unchanged
  - _Boundary: internal/conf, internal/ask/queue.go, their tests_
  - _Requirements: 4.5_
- [x] 4.2 The wire and merge side of temporary rules
  - The rule-addition request accepts a time-to-live between 1 minute and 24 hours and
    rejects others; the rule merge takes a third source, applied after the overlay and named
    `temporary`; the status type gains the write-gate fact, declared and never set, and a
    named constant for the first version that accepts a time-to-live (the version of the
    release that ships increment 4; set when that release is cut, `1.4.0` until then)
  - Done when: codec tests cover the range, merge tests the order file, overlay, temporary,
    and the status golden is unchanged
  - The existing two-source merge keeps its signature; the third source is a new variant
  - _Boundary: internal/api/types.go, internal/api/codec.go, internal/rules (merge variant), their tests, examples/api.md, docs/frontends.md (the ttl line)_
  - _Requirements: 4.4, 4.13_
- [x] 4.3 The temporary rule store in the daemon
  - A rule added with a time-to-live is kept apart from the overlay with an absolute
    deadline, persisted, and dropped at the deadline by a job under the daemon's one runner;
    rules past their deadline at start are dropped before the first load; a corrupt state
    file is moved aside
  - Done when: tests show expiry at the deadline, expiry across a restart, the corrupt-file
    path, and a rule without a time-to-live landing in the overlay byte-identically
  - _Boundary: cmd/snitchd/temporary.go, cmd/snitchd/temporary_test.go, cmd/snitchd/apiwrite_rules.go, cmd/snitchd/state.go (merge call), cmd/snitchd/jobs_split.go_
  - _Requirements: 4.4_
- [x] 4.4 The question model
  - A pure model of one question: program, destination with name, protocol and port, verdict
    so far, trace; block, block temporarily and later keys; the allow keys only when the
    status carries the write-gate fact; the temporary keys only when the daemon's version
    supports a time-to-live; keys ignored for the first 0.6 seconds; a reader sees the facts
    and who may answer; a refusal shows the daemon's reason and stays open; closing as
    answered when a rule now covers the question; and the selection of the oldest undecided
    question from a snapshot and the rules
  - No request other than a rule addition can leave the model; layer pins updated
  - Done when: model tests cover every key, the gate, reader, refusal, allow keys inert
    without the fact, temporary keys absent on an older version, covered-closes, and the
    oldest-pending selection skipping covered keys
  - `cmd/snitch/pins_test.go` is near the 300-line cap: its guard helpers and their test
    move unchanged into a new `cmd/snitch/pins_guards_test.go` before the new package is
    pinned
  - _Boundary: internal/popup, internal/ask/rule.go (temporary variant), cmd/snitch/pins_test.go, cmd/snitch/pins_guards_test.go, docs/frontends.md_
  - _Requirements: 4.1, 4.3, 4.6, 4.8, 4.9, 4.12, 4.13_
- [x] 4.5 The ask verb
  - `snitch ask` shows the question for a given key, or the oldest pending one, in the
    current terminal; says so and exits successfully when nothing is pending; exits as
    answered when the rules change to cover its question; distinct exit codes for answered,
    later and daemon down
  - Done when: end-to-end tests against the stand-in cover answer, temporary answer, later,
    nothing pending, covered by a rule added elsewhere, and daemon down
  - _Boundary: cmd/snitch/ask.go, cmd/snitch/ask_test.go, cmd/snitch/main.go, internal/term (popup adapter), internal/client/clienttest, cmd/snitch/pins_test.go, docs/tui.md (verb line)_
  - _Requirements: 3.6, 4.3, 4.4, 4.7_
- [x] 4.6 The watcher
  - `snitch watch` turns events into questions with the existing policy, queues them, opens
    one at a time in the configured terminal by starting the ask verb with the question's
    key, and settles by the child's exit code; when the rules change it settles queued
    questions a rule now covers; a terminal that cannot start leaves the question queued
    with one log line; a lost daemon pauses and resumes; one watcher per user
  - The terminal comes from the user configuration, or from `-terminal` arguments on the
    watcher's command line, which override it (everything after `-terminal` is the argument
    list; this is how the shipped snippets supply one); with neither, the cannot-start path
    applies
  - The only package that starts a process is the new launcher; the command is an argument
    list, never a shell string; layer pins updated, with a negative test that a trial
    request literal in the question model or the watcher fails the pins
  - Done when: tests with a stub terminal show one question at a time, queue order, snooze
    after later, covered-settles, the `-terminal` override, the failed-start path with no
    terminal at all, reconnect, and a second watcher exiting 1
  - _Boundary: cmd/snitch/watch.go, cmd/snitch/watch_test.go, internal/spawn, cmd/snitch/main.go, cmd/snitch/pins_test.go, cmd/snitch/imports_test.go, docs/tui.md (verb line)_
  - _Requirements: 4.1, 4.2, 4.5, 4.10, 4.11, 4.12, 12.4_
- [x] 4.7 (P) The tray closes its open question when the rules change
  - On the daemon's rules-changed line the tray, which already flushes its waiting
    questions, also closes the open notification; it sends no new request type (a question
    still undecided is asked again by the next event)
  - Done when: a model test delivers the rules-changed line while a note is open and the
    close effect is emitted without a rule being written
  - _Boundary: internal/tray/discard.go, internal/tray/questions.go, internal/sni/notify.go, their tests_
  - _Requirements: 3.6_
- [x] 4.8 (P) The Hyprland snippets and bar example
  - Two compositor snippets with the same behaviour, one for the `.conf` syntax (0.53) and
    one for the Lua syntax (0.57): start the watcher at session start, bind one key to the
    pending question and one to the terminal UI, float and centre windows of the question's
    class; a status-bar example with the state module and the tray module
  - Both start the watcher with `-terminal` and a terminal whose window class is
    `snitch-ask`, and bind the pending question through the same terminal and class
  - Both carry the tray's start, `exec-once = /usr/bin/snitch tray` in the `.conf` syntax
    (amended 2026-12-05: the absolute path, as `docs/tui.md` asks of autostart entries) and the
    same start in the Lua file's own syntax, commented out (the question needs no tray); the
    documentation says to enable it where the bar hosts a system tray
  - A test reads both snippets and asserts each contains the watcher start with `-terminal`
    and the class `snitch-ask`, both bindings, the window rule for that class, and that
    neither names a KDE component
  - Done when: that test is green
  - _Boundary: packaging/hyprland/snitch.conf, packaging/hyprland/snitch.lua, packaging/hyprland/waybar-snitch.jsonc, internal/lsm/snippets_test.go, internal/lsm/snippets_parse_test.go_
  - _Requirements: 3.2, 3.3, 4.1_
- [x] 4.9 The Hyprland package, built, smoked and released
  - The third package: the three files of 4.8 under the shared data directory, depends on
    the base at the same version, no relation to any KDE package, no maintainer script
  - Smoke group on both distributions: files; both snippets checked by pattern against
    their syntax; no relation to any KDE package in the package's metadata; refused against
    a base of another version; removal leaves the base; installed together with the KDE
    package without a file conflict; the package checker passes for it; the release list
    gains it
  - Done when: `dagger call smoke` is green for both distributions and the release output
    directory holds three packages
  - _Boundary: .dagger/deb.go (table entry), packaging/hyprland/control, packaging/hyprland/lintian-overrides, .dagger/smoke.go (Hyprland group, lintian per file already), .github/workflows/release.yml (one more entry), internal/lsm/release_test.go, internal/lsm/releasepins_test.go, internal/lsm/debpkg_test.go, internal/lsm/debkde_test.go (the pins that count packages and assets)_
  - _Depends: 4.6, 4.8_
  - _Requirements: 3.1, 3.6, 11.1, 11.2, 11.3_
- [x] 4.10 Documentation of the question
  - `docs/hyprland.md`: the one include line per syntax, the watcher, the question keys, the
    bindings, the bar module, how the tray is started where the bar hosts one, what works
    without a tray host or notification server, that no terminal is configured by default
    and how to set one; `docs/tui.md` (prose around the
    verb lines, and the configuration keys now read; `session` stays ignored) and the
    front-end guide gain `watch`, `ask` and temporary answers; README
    names the Hyprland package
  - Done when: the README's install section names all three packages and links the page
  - _Boundary: docs/hyprland.md, docs/tui.md, docs/frontends.md, README.md_
  - _Requirements: 3.3, 3.5, 11.5_

- [x] 5. Increment 5: tunnel transport
- [x] 5.1 Recognising tunnel carriers
  - The package's state, classification and facts, with the real process-table reader
    written here behind an injected seam: a program holding
    a tunnel device is a carrier; so is a program named in the operator's list (same
    ownership rule as the operator file); a carrier's UDP to a non-local address on a port
    other than 53 is transport, TCP only when the list says so; everything else is ordinary
  - Done when: tests with fixtures for Tailscale, a userspace WireGuard, OpenVPN and a
    non-carrier pass, including DNS and control-plane flows of a carrier staying ordinary
  - _Boundary: internal/tunnel/carriers.go, tests_
  - _Requirements: 7.1, 7.5, 7.8_
- [x] 5.2 Recognising flows that go through a tunnel
  - A destination whose route leaves through a tunnel interface is classified as inner by
    the state of 5.1, with the real route reader written here behind an injected seam;
    lookups are cached per destination address for 30 s and emptied on any route, rule or
    link change (amended 2026-12-05: a matched prefix can contain throw or more specific
    routes, so a per-prefix cache answers wrongly); the presence of a kernel WireGuard
    interface is reported as a note
  - Done when: tests with an injected route source show inner, not inner, and cache reuse
  - _Boundary: internal/tunnel/routes.go, tests_
  - _Requirements: 7.4_
- [x] 5.3 The daemon marks tunnel traffic
  - Events and entries carry the class as an optional fact, the status lists carriers,
    interfaces and the note; no rule lookup or verdict reads the class; `docs/daemon.md`
    documents the list file and what is not visible for kernel WireGuard; `snitchd status`
    prints a `tunnels:` line with the same facts
  - Done when: pump tests show a carrier's transport and an application's inner flow marked,
    and identical verdicts with and without the tunnel state; the status verb prints the
    new line
  - _Boundary: cmd/snitchd/tunnelfacts.go, cmd/snitchd/events.go, cmd/snitchd/apievent.go, cmd/snitchd/api.go, cmd/snitchd/jobs_split.go, cmd/snitchd/follow.go, cmd/snitchd/ctl_status.go, internal/status/status.go, internal/status/status_split_test.go, internal/api/types.go, internal/api/table.go, examples/api.md, docs/daemon.md, docs/frontends.md (fact line)_
  - _Requirements: 7.1, 7.3, 7.7_
- [x] 5.4 Counting once in the clients
  - Totals and the egress graph exclude transport by default and the key `v` includes it
    (`T` is the trial key and `t` the window key; neither is touched); the
    overview lists transport marked as such and marks inner flows; no question is asked about
    transport that is merely observed, a blocked one still asks; `docs/tui.md` names the key
  - Done when: table and policy tests show the totals with and without transport and the
    question rule; goldens for the marks are green
  - _Boundary: internal/ask/question.go, internal/table/totals.go, internal/tui/tunnel.go, internal/tui/keys.go, internal/tui/model.go and update.go (the switch's state and handler), internal/tui/graph.go (one call), goldens, docs/tui.md (key line)_
  - _Requirements: 7.2, 7.3, 7.4, 7.6_

- [ ] 6. Increment 6: location and charts
- [ ] 6.1 (P) The location reader
  - A daemon-only package that opens the two database files from a directory, answers
    country and network for a public address, nothing for local addresses, and reports
    availability, reason, build date and attribution; files not owned by root or writable by
    others are ignored with a reason; the reader does file I/O only
  - Tests use two small fixture databases committed under the package's test data, with a
    note recording how they were produced; no writer library enters the module
  - The client binary's forbidden-import list gains the database library
  - Done when: tests cover hit, miss, local, missing directory and wrong owner
  - _Boundary: internal/geo/geo.go, internal/geo/testdata, go.mod, go.sum, cmd/snitch/imports_test.go_
  - _Requirements: 8.1, 8.2, 8.4_
- [ ] 6.2 The daemon serves location
  - Fresh events, entries and learned observations carry country and network; a replaced
    file is used without a restart; the status reports availability, date and attribution;
    tunnel-inner addresses are labelled as such instead of located; `docs/daemon.md` names a
    freely licensed database, its install and update commands and its attribution;
    `snitchd status` prints a `geo:` line with the same facts
  - Done when: pump tests show the facts present with a database and absent without one with
    every other output unchanged, and a swapped file picked up; the status verb prints the
    new line
  - _Boundary: cmd/snitchd/geofacts.go, internal/geo/reload.go, cmd/snitchd/events.go, cmd/snitchd/apievent.go, cmd/snitchd/api.go, cmd/snitchd/config.go (directory flag), cmd/snitchd/jobs_split.go, cmd/snitchd/follow.go, cmd/snitchd/ctl_status.go, internal/status/status.go, internal/status/status_split_test.go, internal/api/types.go, internal/api/table.go, internal/rules/learn.go, examples/api.md, docs/daemon.md, docs/frontends.md (fact line)_
  - _Depends: 5.3_
  - _Requirements: 8.1, 8.3, 8.4, 8.5, 8.6_
- [ ] 6.3 The series request
  - A reader request returns sent and received bytes per step for a window, for all programs
    (transport excluded unless asked) or one; minute steps up to an hour, hour steps beyond;
    the reply says from when data exists and, in a boolean `recvCounted`, whether received
    bytes are counted at all (`RecvCounted` in the design)
  - Done when: tests cover both rings, one program, the transport switch, a window older
    than the daemon, and the "received not counted" flag
  - _Boundary: cmd/snitchd/apiseries.go, internal/api/series.go, internal/api/window.go, internal/api/dispatch.go, internal/api/codec.go (request type and its validation), internal/api/types.go, internal/client/clienttest (stand-in serves it), examples/api.md, docs/frontends.md (series line)_
  - _Depends: 5.3_
  - _Requirements: 10.1, 10.7_
- [ ] 6.4 (P) The drawing canvas
  - A pure canvas with braille and ASCII output, a line plot with axes, and sized marks
    (not yet linked into the binary; 6.7 pins it)
  - Done when: output goldens for both character sets are green
  - _Boundary: internal/chart_
  - _Requirements: 9.7, 10.1_
- [ ] 6.5 (P) The land mask and country positions
  - A generator turns the public-domain coastline and country data, committed beside it with
    their sha256 recorded, into an embedded land mask and a table of country positions;
    projection from latitude and longitude to a grid
  - Done when: projection tests hit the four corners and known cities, and the committed
    mask equals the generator's output from the committed input
  - _Boundary: internal/geomap, tools/landmask_
  - _Requirements: 9.1_
- [ ] 6.6 Aggregations for the views
  - From the client's table: traffic by country with the programs and destinations behind
    each, an unlocated count, and traffic by protocol and port with well-known names and an
    `other` remainder; each for all programs or one, each excluding tunnel transport unless
    the include switch of 5.4 is on
  - The new files name no bare `"tcp"` or `"udp"` literal (the client's pins refuse them):
    the protocol words come from named constants in `internal/api`, which the pins do not
    scan
  - Done when: table tests cover both aggregations, the single-program filter, `other`, and
    the transport switch
  - _Boundary: internal/table/places.go, internal/table/protocols.go, internal/api (protocol constants), tests_
  - _Depends: 5.4, 6.2_
  - _Requirements: 7.2, 9.3, 9.5, 10.4, 10.5_
- [ ] 6.7 Views, keys and help
  - The terminal UI's two views become a set of five with a help overlay (the three new
    ones as placeholders that 6.8–6.11 fill); one key each for map, bandwidth, protocols
    and help, `a` for all programs in a chart, `c` to switch a chart's measure between
    bytes and connections (held by the model beside the transport switch of 5.4) and
    `[` `]` to step to the previous and next program; the existing keys and bar charts are
    unchanged; the overview's key line points to the help; the new packages are pinned
  - Named golden edit: the overview key line
  - Done when: every existing golden except the named one is unchanged and the help overlay
    lists every key in the key table
  - _Boundary: internal/tui/model.go, screen.go, keys.go (all new keys of 6.8–6.11 are declared here, including program stepping), help.go, overview.go (key line), internal/term/input.go, cmd/snitch/pins_test.go, docs/tui.md (key lines)_
  - _Depends: 6.4, 6.5_
  - _Requirements: 10.6_
- [ ] 6.8 The map view
  - Land, one mark per location scaled by bytes or connections (`c` switches the measure),
    allowed and denied distinguishable without colour and without extended characters, the
    selected program's destinations only (`a` returns to all programs), the attribution
    line, the transport switch, and a plain statement when location is unavailable
  - Done when: goldens at 80x24 and 160x50 for filled, single-program and unavailable are
    green, and one golden shows the marks in the connections measure
  - _Boundary: internal/tui/viewmap.go, goldens_
  - _Depends: 6.6_
  - _Requirements: 7.2, 8.3, 9.1, 9.2, 9.4, 9.7_
- [ ] 6.9 Mark selection and the map's fallback table
  - The existing `up` and `down` keys move a selection between the marks, and the lines
    under the map list the programs, destinations and amounts behind the selected mark (one
    call from `nav.go`); below 24 rows, or with the character set `ascii`, the per-country
    table replaces the map, in either measure, with its own cursor; destinations without a
    known location are one count line in both
  - Done when: goldens show a selected mark with its listing, the fallback table at 80x20
    and in ASCII, and the unlocated count; every existing golden except those is unchanged
  - _Boundary: internal/tui/viewmarks.go, internal/tui/nav.go (one call), goldens_
  - _Depends: 6.8_
  - _Requirements: 7.2, 9.3, 9.5, 9.6, 9.7_
- [ ] 6.10 The bandwidth view
  - A line chart of bytes per second for all programs or the selected one, stepping to the
    next and previous program, advancing with the daemon's summaries, stating from when data
    exists; sent always, received when the daemon counts it and otherwise the legend says
    "received: not counted"; the transport switch applies
  - Done when: goldens at 80x20 and 160x50 are green, with and without received bytes, and a model
    test shows the chart advancing on a summary and switching program without leaving the view
  - _Boundary: internal/tui/viewband.go, internal/tui/series.go, internal/client/client.go (series allowed like snapshot), cmd/snitch/pins_test.go (series request), docs/frontends.md (series line), goldens_
  - _Depends: 6.3_
  - _Requirements: 7.2, 10.1, 10.2, 10.3, 10.7_
- [ ] 6.11 The protocol view
  - Bars by protocol and port for the window, by bytes or connections (`c` switches the
    measure), for all programs or the selected one; the transport switch applies; a
    `since HH:MM` line when the daemon started later than the window (the status's
    `started`), as the bandwidth chart has
  - Done when: goldens at 80x20 and 160x50 are green, one of them with the `since` line and
    one in the connections measure
  - _Boundary: internal/tui/viewproto.go, goldens_
  - _Depends: 6.6_
  - _Requirements: 7.2, 10.4, 10.5, 10.7_
- [ ] 6.12 Country and network beside the destination
  - The overview's destination rows and the question show country and network when known
  - Done when: goldens with and without location are green in both packages
  - _Boundary: internal/tui/place.go, internal/tui/overview.go (one call), internal/popup, goldens_
  - _Depends: 4.4, 6.2_
  - _Requirements: 8.7_
- [ ] 6.13 Documentation of the views
  - `docs/tui.md`: prose for the three views, the help overlay, the map's fallback and
    attribution, the "received: not counted" legend; README text samples of the views
  - Done when: `docs/tui.md` has a section per view and the README links them, with
    `go test ./cmd/snitch` (the documentation test) still green
  - _Boundary: docs/tui.md, README.md_
  - _Requirements: 11.5_
- [ ] 6.14 The inbound byte counter in the kernel (gated: needs the operator's go)
  - A separate kernel object on the inbound path that adds packet lengths to a per-socket
    map and passes every packet through a single return, reading no rule, mode or kill
    state; bindings regenerated
  - Done when: `dagger call bindings` reports no difference and a source test asserts the
    object has exactly one return statement and no reference to the rules, control or kill maps
  - _Boundary: bpf/counters.bpf.c, .dagger/linters.go (cppcheck list), internal/bpf/gen.go, internal/bpf (generated), internal/bpf/abi_test.go_
  - _Requirements: 10.1_
  - _Blocked: gated; the operator gave no go on 2026-11-28_
- [ ] 6.15 The daemon counts received bytes (gated with 6.14)
  - Attached only with its daemon flag; a load or attach failure is logged once and leaves
    everything else running; the sweep adds received bytes to entries, buckets, summaries
    and the series, which then reports them as counted
  - Done when: tests with a stubbed map show received bytes in entries and series, and the
    failure path leaves sent-byte counting intact
  - _Boundary: cmd/snitchd/counting.go, cmd/snitchd/countin.go, cmd/snitchd/config.go, cmd/snitchd/jobs_split.go, internal/api/bytes.go, internal/api/window.go, internal/api/types.go, internal/api/table.go, examples/api.md, docs/frontends.md (bytesRecv line)_
  - _Requirements: 10.1_
  - _Blocked: gated; the operator gave no go on 2026-11-28_
- [ ] 6.16 The inbound counter's root check, run by the operator (gated with 6.14)
  - `scripts/root-checks.sh` gains a monitor-mode step that attaches the counter, keeps an
    inbound SSH session and an RDP connection open through it, and shows received bytes rising
  - Done when: the operator's pasted run is recorded in the notes with both sessions intact
  - _Boundary: scripts/root-checks.sh_
  - _Requirements: 10.1, 11.7_
  - _Blocked: gated; the operator gave no go on 2026-11-28_

- [ ] 7. Close-out
- [x] 7.1 Documentation cross-check
  - A test compares the optional facts and request types in the API types with
    `examples/api.md`; the front-end guide lists the new facts; steering and roadmap point
    the superseded items (`headless-deb`, `popups-trace`, `unknown-bucket`,
    `vpn-double-count`, `geoip-charts`) to this spec; the named constant of 4.2 (the first
    release that accepts a time-to-live) is checked against the version this spec ships as
  - Done when: that test is green and the roadmap has no open item this spec delivered
  - _Boundary: internal/api/doc_test.go, examples/api.md, docs/frontends.md, .kiro/steering/*.md, CLAUDE.md, .dagger (comments only: "eight-check lint contract" in five places, seven checks exist), cmd/snitchd (a TestMain that makes the iterator loader a failing stub for the whole package, so no test can load a kernel object)_
  - _Requirements: 11.8, 12.5_
- [x] 7.2 The whole tree is clean
  - Done when: `gofmt -l .` prints nothing and `go vet ./...`, `go test -race ./...`,
    `sh scripts/caps.sh`, `dagger call lint-all`, `dagger call bindings` and the smoke on
    both distributions are green
  - _Requirements: 11.2, 11.3, 11.6_
- [ ] 7.3 Host checks, run by the operator
  - `scripts/split-check.sh` (read-only apart from the operator's answers): on chandali with
    the base and the KDE package, the tray appears after login and `snitch ask` answers a
    question; on a Hyprland host without KDE, on each of the two configuration syntaxes, the
    include line starts the watcher in later sessions, the binding opens a floating
    question, the bar shows the state and, with a tray module, the tray icon; with neither
    tray host nor a notification server the question still works
  - Done when: the three pasted runs (chandali, Hyprland 0.53, Hyprland 0.57) are recorded in the notes
  - _Boundary: scripts/split-check.sh_
  - _Requirements: 2.2, 3.2, 3.4, 3.5, 11.7_

## Implementation Notes

- Provenance: the plan went through six independent sanity reviews over three sessions
  (15, 6, 2, 2, 1 and 1 blocking findings, each round's repairs confirmed by the next). The
  last repair (the measure key `c`, the map view split into 6.8 and 6.9) is unreviewed; the
  operator approved the plan as written on 2026-11-28 and decided the inbound byte counter
  stays gated.
- The controller (kiro-impl) dispatches one implementer and one independent reviewer per
  sub-task. A task whose "Done when" needs the operator's pasted run (2.7, 3.4, 7.3) is
  implemented up to its script and then carries `_Blocked: awaiting the operator's run_`
  until that run is recorded here.
- 1.1: `internal/lsm/deb_test.go` pins the base tree and the group 2 table by reading the Go
  constants `debTreeScript` and `smokeFreshInstallScript` by name. Tasks 1.2-1.5 restructure
  them: re-anchor those tests in the same task; the controller counts `internal/lsm/deb*_test.go`
  as inside their boundaries. The file is at 297 lines, so new tests go in a new file. The
  pins see absolute paths only (a relative write after `cd /pkg` is not listed); group 2's
  closing line derives its file count from the PAYLOAD table.
- 1.2 (two REJECTED rounds): round 1 found that the design's conffile autostart entry
  survives `apt remove snitch-kde` (dpkg deletes conffiles only on purge), against 2.5. The
  operator first ruled for a `postrm` that unlinks the entry on remove; round 2 found that
  dpkg then treats the entry as deleted by the administrator and a reinstall does not restore
  it (against 2.2). Final ruling: the entry is a regular file and `snitch-kde` has no
  maintainer script. Design and tasks amended. Widened by the controller: 1.4 owns the KDE
  lintian overrides' install line in `.dagger/deb.go` and its pins (lintian 2.144 gives the
  uncompressed KDE deb two error-class tags the base overrides; a non-conffile entry under
  `/etc` may add `file-in-etc-not-marked-as-conffile`, to be overridden with the design's
  justification).
- 1.2: closed with the controller's two-build proof at d74cebb (tag v0.0.0-split, deleted
  afterwards): `dagger call deb` (the pipeline) and a second, cache-free assembly of the same
  tree scripts in the pinned `debian:forky` image, with the pipeline's own binaries, the
  commit's epoch and the same version, give byte-identical files for both packages and their
  sidecars (`snitch` fcc52c07..., `snitch-kde` b010abcd...); `dpkg-deb -f` shows every
  relation. The KDE package's three lintian error-class tags are 1.4's overrides.
- 1.3: closed with the deb lane green on both distributions at be2daa4 (scratch tag
  `v1.3.0-split`). The scratch tag must sort above 1.2.0 (group 12 refuses anything else)
  and, from 1.4 on, at or above 1.3.0 (the KDE package declares `Breaks`/`Replaces:
  snitch (<< 1.3.0)`). Evidence from the lane: on a host with nothing installed the base's
  closure with recommends is 14 packages (bpftool and its library chain; no session bus,
  desktop or graphical library) while 1.2.0's lists dbus; the upgrade 1.2.0 to 1.3.0-split
  leaves the rules and operator files byte-identical, removes the old launcher entry, keeps
  both units enabled and asks the stand-in for exactly one restart.
- 1.4: closed with the deb lane green on both distributions at c7568df (scratch tag
  `v1.3.0-split`), on the second run: the first failed before any group because the driver's
  download of the released 1.2.0 deb stalled (`curl: (35) Recv failure: Connection reset by
  peer` after 150 s; the same file downloads in 1.5 s from the host). That fetch is the one
  network step the engine does not cache and has neither a timeout nor a retry; hardening it
  is queued as a follow-up (timeouts and `--retry-all-errors`, with a pin). Evidence from the
  lane: group 13's five files all 0:0 and byte-equal to the deb, dpkg's control files exactly
  `list md5sums` (no maintainer script), systemd asked for nothing through install, removal
  and reinstall, the user's disabling entry the same file, the entry back after installing
  again; lintian passes for both package files on both distributions. Group 8's tray exercise
  runs from inside group 13 and is no longer a driver line of its own.
- 1.5 (review): the release workflow's `published=(...)` list is the one place a new
  package is added. `internal/lsm/release_test.go` pins exactly eight assets and
  `debpkg_test.go` pins the package table's two names, so 4.9 (the Hyprland package) edits
  those pins too: its boundary is widened accordingly. Stale "six assets", "one deb" and
  "ten assertion groups" wording outside every boundary (`.dagger/pins.go`, comments in
  `.dagger/smoke.go`, `docs/development.md`) is 1.8's: its boundary is widened too.
- 1.5: closed with `dagger call actionlint` PASS and the deb lane green on both
  distributions at 437beea (scratch tag `v1.3.0-split`): the lane's directory holds the base
  and the KDE package with their sidecars, the four names the publish list derives for the
  tag. That lane was also the first real run of the hardened fetch of the 1.2.0 deb (the
  follow-up of 1.4): it downloaded once per distribution without a retry.
- 1.6: closed after two review rounds (round 1: the verb predicted a bad line's answer id
  itself and missed the daemon's `bad json` answer with id 0 for a line that carries an id;
  now it asks the daemon's own decoder, `api.Parse`, read-only). `cmd/snitch/apiverb.go` is
  exactly at the 300-line cap and `apiverb_test.go` one line under it: the verb's further
  tests live in `apiverb_end_test.go` (in the boundary by the controller's ruling), and
  anything new for this verb goes into a new file. A signal exits 1 in the request phase and
  0 in the follow phase; the signal notifier is an injected dependency of the verb.
- 1.7: closed after two review rounds (round 1: the example's local-network check answered
  "not local" for every IPv4-mapped address, because its `case` branch recursed and then fell
  through to `return 1`; a durable pin now compares the check with `ask.Local` over the same
  address lists, which also caught a zoned address) and with the deb lane green on both
  distributions at 0604c5d: group 15 shows the example, with only the base installed,
  displaying the state, being asked about `curl` to 8.8.4.4, answering `b`, and the daemon
  recording exactly one deny rule. `cmd/snitch/guide_test.go` is at 292 lines. The example
  rejects a zoned address as "not an address" before its local check (the daemon emits no
  zones).
- 1.8: closed after two review rounds (round 1: two present-tense counts were wrong, "fifteen
  smoke groups" and "three packages": there are fourteen groups, numbered to fifteen with 14
  the Hyprland package's, and two package rows today). Every count in `docs/ci-debs.md` was
  re-checked against the code by the reviewer. Left for 7.1 by the controller's ruling: five
  pipeline comments say "eight-check lint contract" while seven checks exist
  (`.dagger/smoke.go` twice, `deb.go`, `build.go` twice).
- Increment 1 complete (2026-11-29): the deb lane is green on both distributions at 0604c5d
  for every group, and the eight release assets derive from one list. Not done by design:
  `snitch-hyprland` (increment 4), the allow keys of any question (`write-gate`). Pushes,
  tags and the release are the operator's.
- 2.1: closed after two review rounds (round 1 rejected only for wiring the boundary lacked:
  the CodeQL trace and cppcheck now name `bpf/owners.bpf.c`, the records state nine slots) and
  with the pipeline's whole lint set green on 8b3e002, including the bindings check ("identical
  to the regeneration with Debian clang version 21.1.8 (13)"). The Owners object was never
  loaded: its first load is the operator's root check (2.7). It reads the cookie from
  `sk->__sk_common.skc_cookie.counter` by CO-RE, not through the helper; a socket whose cookie
  was never generated reads 0 and binds nothing. For 2.3: a record read without a reference can
  be stale for a task that execs or exits mid-walk, so a zero identity or a pid that is gone
  stays unbound. Its boundary also covers the `owner_miss` row of `examples/api.md` and the
  counter comment in `internal/api/types.go`.
- Controller routine from here: the pipeline's whole lint set (`dagger call lint-all`) runs
  on every commit from the private clone; implementers run golangci-lint from the pinned
  image before reporting. It caught an errcheck finding task 1.6 had shipped (fixed in
  8b3e002).
- 2.2: closed after two review rounds (round 1: `BindOwner` accepted an empty program name,
  which would have put `"program":""` on the wire; and nothing pinned that late-bound bytes
  keep their time) and with the pipeline's lint set green on 0f48503. Design on record: the
  origin is part of the row's key, so a program's inbound and earlier bytes are two rows
  without destination, apart from its event-made rows (parked bytes carry no destination);
  a client written before the fact shows one of the two. `BindOwner` refuses an empty program
  and `unknown` without a path. Until 2.3 calls `LookupPass`, nothing books a never-bound
  cookie: 2.3 must run the pass whenever cookies are parked (its Done-when says so).
- 2.3: closed after two review rounds (round 1: the netlink reply layout was pinned only by a
  cross-check against `ss`, which CI's image lacks, and the new decoders had no fuzz targets)
  and with the pipeline's lint set green on 6fa0b6a. Design on record: `inbound` versus
  `earlier` is an exact join on the socket cookie through the kernel's socket diagnostics
  (design.md "Allowed Dependencies" amended: a socket's cookie is not its inode, and a join by
  pid is ambiguous); the request asks only listening and established sockets; the rate limit
  is "one run per 9.9 s" on the clock's monotonic reading (the ticker is the real bound; the
  slack keeps a steady clock from dropping ticks); the loader of the iterator is a
  package-level seam. For 7.2: a `TestMain` that installs a failing loader stub for the whole
  package would make "no test loads a kernel object" structural; today each test that
  reaches the job list swaps the stub itself. The iterator itself is still unloaded: the
  operator's root check (2.7) is its first load.
- 2.4: closed with the review's APPROVED on round 1 and the pipeline's lint set green on
  d701908. Design on record: one resolution (the kernel's path, then `/proc`, then the cache
  by executable identity, then nothing) feeds the log line, the API event and the learned
  observation through ONE `/proc` read per event; the cache is a package-level seam
  (`exePaths`, as the loader of 2.3), bounded at 4096 entries first in first out; the owner
  job feeds it and names a gone process through it; `Get`/`Put`/`Len` are ready for 3.2's
  ancestors. Recorded limit (reviewer's decision, stated in the code): a `/proc/<pid>/exe`
  read is not compared with the event's identity, so an exec or a pid reuse in that window
  remembers a path under the old identity until its next successful lookup; only the path
  (and the learned file's derived name, which follows it) can be wrong, never a configured
  name, a verdict or a counter.
- 2.5: closed with the review's APPROVED on round 1 and the pipeline's lint set green on
  2a89424. On record: the named golden edits are three lines in three files (the bucket row in
  `overview.golden`; the detail pane's `program` line in `inspect_before/after.golden`, which
  carried the `unknown` TITLE rather than the bucket and had to change for "no row is titled
  unknown"); `internal/tui/graph.go` took three changes, each required and pinned (the source
  count, a source without destinations drawn as one line, a source column that widens for a
  long label; the layout is unchanged for every label that fitted before); the detail pane
  prints a path-named row's path once (base name in the name column, path in the path column)
  and explains a mark on an `origin` line; under a program-wide deny the marked leaves show
  `[ ]` because a rule has no destination to match for them; every path-less program shares
  one row titled by its latest process name; a long process name is middle-elided in the
  graph at 80 columns, as long paths are. The naming rule moved to `internal/ask` in 2.6.
- 2.6: closed with the review's APPROVED on round 1 and the pipeline's lint set green on
  ca4c402. On record: the one naming rule is `ask.Label(program, path, comm)` in
  `internal/ask/label.go` (the label's home, which the tray, the table and the popup import);
  `table.Label` delegates and sanitises the whole label; the rule returns a plain string
  because `internal/ask` imports `internal/api` types only. The tray's menu has no
  per-program rows, so only its question notes changed. For 4.4 (the popup): a terminal
  must wrap `ask.Label` and every process name in `clean.Text`, as `label.go`'s header says;
  a notification need not. For 7.1: the package doc of `internal/ask/question.go` lists the
  package's files without `label.go`.
- 2.7: the step is written, reviewed (two rounds: the listener closed the pre-daemon
  client's accepted socket on the second accept, so the `earlier` row existed only by timing,
  and a failed setup left the exit code at zero; both fixed) and committed as 993cd79; the
  task waits for the operator's run on the dev VM. Command: `sudo scripts/root-checks.sh --at
  <commit>` from the repository; on success the new lines are `RESULT owners-check PASS`
  after `PASS  A1 ...`, `PASS  A2 API: ...`, `PASS  O1 owners iterator loaded: runs N, bound
  M cookies`, `PASS  O2` (the listener's accepted socket, `inbound`), `PASS  O3` (the
  pre-daemon connection, `earlier`), `PASS  O4 ... O7` (O6 prints `owner_miss`), then
  `RESULT monitor-run exit 0`. A FAIL names its check and the evidence; O1 prints the
  iterator's reason in full when it did not load. Not provable without root: that byte
  counting sees loopback, the iterator's first load and walk, the live socket-cookie join.
  The pipeline's whole lint set is green on 993cd79 (shellcheck over the new helper included).
- 3.1: closed with the review's APPROVED on round 1 (confirmed again after a follow-up that
  reads the inode pointer once per ancestor) and the pipeline's lint set green on 7d28004,
  bindings check included. On record: `struct event` is 472 bytes (`trace` 336, `trace_len`
  464, `trace_cut` 465, `pad` 466) and `struct trace_slot` 16; the walk runs only inside the
  reserved block after the verdict, and in the object the ordered effects before the reserve
  are identical to the previous commit's and only the file release and the return are
  reachable after the submit; it costs eight CO-RE reads per ancestor (67 per full event
  with the cut check) and a 312-byte frame of the 512 the verifier allows; the ring is 2 MiB
  and every map's entry count is pinned (`internal/bpf/maps_abi_test.go`); `traceOf` exposes
  the raw slots, clamped to eight. Not provable without a load (the first is 3.4's root
  check): that the verifier accepts the walk, and two mutations no test catches, the
  zeroing of the slots removed and the cut flag inverted. For 3.2: slots carry kernel
  tgids (the host pid namespace); an ancestor whose identity read fails is dropped and ends
  the walk, the event going out with the slots so far (6.6). The two "not loaded yet"
  comments in `bpf/snitch.bpf.c` go stale once 3.4 passes.
- 2.3 follow-up (2026-11-29): `TestOwnerLookupTicksWhileTheStatusReadsIt` waited a fixed
  20 ms for a condition and failed under load at one processor (18 of 40 under a fuzzer;
  found during 3.1's completion gate, after it had passed the review and the controller's
  own checks). Fixed in 2462ba9: a fixed number of ticks gated on every reader having read,
  plus one yield past the handshake. The first fix omitted that yield and made the test
  stable by blinding it: a planted race (the daemon's `bound` counter made a plain field)
  was reported in 0 of 20 runs where the original test reported 19 of 20; with the yield,
  20 of 20 at one and at two processors, by the implementer's, the reviewer's and the
  controller's own runs. Binding since then (controller's protocol for every later task):
  no test uses a fixed sleep as a wait for a condition; a test that starts goroutines is
  proven under load at `-cpu 1,2 -race`; and a concurrency test must be shown to report a
  planted race at the same processor counts. Both the implementer and the reviewer
  disclosed a harness fault of their own on the way (arguments that never ran; a grep that
  missed a tab): count only from runs that demonstrably built and executed.
  The pipeline's whole lint set is green on 2462ba9.
- 3.2: closed after three review rounds and with the pipeline's lint set green on 0d50bf0.
  On record. The naming order is CACHE-FIRST by the executable identity the kernel read for
  the slot (the configured program, else the path remembered for that identity, else `/proc`
  while the ancestor lives, on a miss only, else the pid alone): the controller's brief had
  `/proc` first, and the review showed that wrote an unverified read under the slot's
  identity on every event, multiplying the limit of 2.4 by up to eight. Costs as measured
  (strace at the pump): a remembered ancestor 0 readlinks; a never-seen live ancestor 1; an
  ancestor already gone at its first sight one failing readlink per slot per event (it stays
  its pid alone); a zero identity one per event. A step's `program` is always by the
  identity; its `path` comes from the one read by pid, which is not compared with the
  identity. Rounds two and three were wording: two added sentences were untrue, and an audit
  of 42 absolutes in the added text found one more word. design.md's Data Contracts example
  was amended (1560b0a: the trace lists ancestors only). A row carries the trace of its most
  recent event that has one, so a row's trace can be newer than the last event line a client
  received. For 4.4: the popup renders the trace through the shared rendering of 3.3.
- 2.7, FIRST REAL RUN (operator, dev VM `debb`, kernel 7.2.6+deb14, 2026-11-29, commit
  993cd79, `rc=1`): every pre-existing root check passed (DNS root tests 58/58; `RESULT
  api-check PASS`, 0 failed steps; `RESULT monitor-run exit 0`: the daemon ended on its own).
  The owners step ran end to end (A0, A1, A3 PASS; the earlier client and both connections
  alive throughout; nothing left behind) and FAILED at what it exists for: the kernel
  verifier REJECTED the socket-owner iterator of 2.1 at its first load:
  `owners iterator unavailable: assign values: field OwnerOfFile: program owner_of_file:
  load program: permission denied: 10: (0f) r3 += r1: R3 pointer arithmetic on ptr_or_null_
  prohibited, null-check it first`. The daemon behaved as designed: one log line, the
  `owners` section unavailable with the reason, everything else untouched. Diagnosis from
  the object (`llvm-objdump` of `iter/task_file`): instruction 0 loads `ctx->task` and 1
  null-checks it; 2 loads `ctx->file` and 3 null-checks it; but 5 RELOADS `ctx->file` from
  the context (a fresh ptr_or_null the check never refined) and 10 does `r3 += r1` on it for
  the `f_inode` read; `ctx->task` is used the same way later. In the iterator context both
  fields are PTR_TO_BTF_ID_OR_NULL: the source reads `ctx->file` twice (in the check and in
  `socket_of(ctx->file)`) and clang rematerialised the second load. Fix (a 2.1 follow-up,
  not yet made): load `ctx->task` and `ctx->file` once into locals, null-check the locals,
  hide them from the optimizer after the check (`asm volatile("" : "+r"(x))`, the kernel's
  OPTIMIZER_HIDE_VAR idiom) and use only the locals; prove in the disassembly that each
  context field is loaded exactly once; regenerate the bindings; then a second run of this
  task. Also recommended with it: the daemon's one log line prints the verifier's FULL log
  on a load failure (cilium/ebpf's `VerifierError.Log`; the run showed "(15 line(s)
  omitted)"), and the step keeps reading until two lookup passes ran when O1 fails. OPEN,
  undetermined by this run: whether the cgroup egress hook counts loopback traffic on the
  VM (owner_miss read 0 and no row existed because the step stopped at O1 before the second
  pass could book anything; `count_egress` filters nothing by device).
- 2.1 follow-up and 2.7 diagnostics (2026-11-29, 956a244 and 096ec6e; NOT ticked, 2.7 waits
  for its second run). The fix: `owner_of_file` reads `ctx->task` and `ctx->file` once into
  locals, null-checks them, hides each from the optimizer after its check (`asm volatile("" :
  "+r"(x))`) and uses only the locals. Evidence in the regenerated object (`llvm-objdump -d -r
  -j iter/task_file internal/bpf/owners_x86_bpfel.o`): insn 0 `r8 = *(u64 *)(r1 + 0x18)`
  (file) and insn 1 `r6 = *(u64 *)(r1 + 0x8)` (task) are the only loads of either field; 2 and
  3 null-check them; every later arithmetic on them is on those registers (8-9 and 27-28
  `r3 = r8; r3 += r1`, 69-70 `r3 = r6; r3 += r1`, 77 `r6 += r1`); the only other context load
  is `meta` (128). `bindings-regen.sh --docker --check`: identical; only the object changed.
  Diagnostics: the log lines of the owners iterator, the DNS tap and the main program's load
  carry the whole verifier log (`VerifierError` printed with `%+v`; `cmd/snitchd/verifierlog.go`),
  while the status and API reasons keep the short message. The owners step no longer stops at
  an unavailable iterator: it reads on until `owner_miss` rises (two lookups ran over a parked
  cookie; the status serves no lookup count for an unavailable iterator) or its bound passes,
  and a failed O1 prints `owner_miss` and the unresolved rows. A new `info  L1` line prints the
  second client's own row (python3 -> 127.0.0.1:PORT) with its `bytesSent` against the 20-byte
  line it sent: above zero means `count_egress` counts loopback on the host, zero that it does
  not (then the inbound and earlier rows cannot get bytes and O2/O3 fail for that reason).
  Three replay cases added (21 of 21). Not provable without root: that the verifier accepts
  the object now; the disassembly shows only that the rejected pattern is gone.
- 3.1 walk, disassembly review (2026-11-29, before any load): in both `lsm/socket_connect` and
  `lsm/socket_sendmsg` the walk shows NO reload-after-null-check and no arithmetic on a
  possibly-NULL pointer. Every pointer arithmetic in it is on the task from
  `bpf_get_current_task_btf()` (trusted, never NULL; spilled to and refilled from the stack,
  which keeps its type), on the reserved record (checked once after `bpf_ringbuf_reserve`,
  never reloaded; the slot pointer is it plus constants, bounded by the counter's `!= 8` exit),
  or on scalars the probe reads returned (node, parent, mm, exe_file, inode, sb), on which
  arithmetic is always allowed. Every exit of the walk reaches `bpf_ringbuf_submit`. The two
  null-checked pointers refilled from the stack (the kfunc's exe file, the control value) are
  the code before 3.1 that loaded on the VM. The frame reaches fp-0x138 (312 bytes). Nothing
  was changed. Not ruled out: a refusal for the walk's state count or another reason the
  disassembly does not show; its first load is the main daemon's start in either root check
  run (a refusal stops the attach: nothing enforced, the heartbeat absent, which is allow).
- 3.3: closed 2026-11-29 on 5ee2479 after four rounds and two independent reviewers, with the
  pipeline's lint set green on that commit. Rounds 1 and 2 were rejected for dropping the
  pane's `mode` line (tui 2.5; at 80 columns the header cuts a trial's deadline), and the
  round-2 decision ("the trace displaces the rule line, else the mode line") is WITHDRAWN.
  As built: the mode line always stays and the pane keeps seven lines; the trace sits on the
  seventh line; with two or more rules it takes the second rule line's place and the first
  rule line is fitted with `clean.Middle` and ends in ` (+N more)`, N = rules - 1, inside
  the terminal's width. The pane shows the trace of the row's most recent entry, the tray's
  question the trace of its event (`Started by:` after the program lines), so the two can
  differ. `noteQuestion` now cleans every body line (`bodyOf`) and the summary with
  `clean.Text`: a path or step name with a newline can no longer forge a line. Queued, not
  done: the fitted rule line's middle cut falls in the destination (`api.ex…tcp/443`); a
  cut that spends the note and the file's directory first needs `detailRulesLines` in
  `overview.go`, outside this task's one-call boundary. The untraced pane's second rule
  line still loses its count past 80 columns (older than this task).
- 3.4 (2026-11-29, c9af6fc; NOT ticked, awaiting the operator's run). `root-checks.sh` step 3
  runs, monitor mode only: (a) the previous release (`--previous REV|BINARY`; default the
  latest tag before the commit under test, built as the user in a temporary worktree) for
  40 s under the client load: 200 short-lived python3 clients, 4 at a time, each a UDP
  connect to 192.0.2.99:9 (a UDP connect sends no packet) in an inner shell that does not
  exec it, then the exit; `LOAD previous` prints the decisions and `event_lost` the load
  added; (b) the build under test for 120 s (was 75 s): api-check, the same load (`LOAD
  this`), `tui-check.sh --trace 192.0.2.99` (`RESULT trace-check`: the API's row for the
  exited clients carries a trace of at least three levels, the overview frame titles no row
  `unknown`, and the row's detail pane shows the trace with at least three levels), `RESULT
  event-loss` (this build's lost/decisions not above the previous release's), then the owners
  assert. The screen is read as a whole frame (a size change makes the renderer redraw all of
  it); the screen step ran locally against the clienttest stand-in with the tree's TUI (a
  plain trace, a cut one, an unidentified row) and failed as it should for an address with no
  row. It reads the detail pane's `trace` line, which is 3.3's (uncommitted at the time of
  writing), so the run must be at a commit holding 3.3 and c9af6fc. `--at` tests that commit's
  tree, but the script that runs is the checkout's own, so the VM's checkout must hold
  c9af6fc too (for 2.7's run at 096ec6e any checkout from 993cd79 on will do: root-checks.sh
  did not change in between). Command: `sudo scripts/root-checks.sh --at <that commit>`. A pass: `LOAD previous (snitchd v1.2.0...)`
  and `LOAD this` lines, `RESULT trace-check PASS` (its notes: `api: ... trace of N
  level(s)`, `screen: K program row(s), none titled unknown`, `screen: the row of 192.0.2.99
  shows a trace of N level(s)`), `RESULT event-loss PASS: this build lost X of D events, the
  previous release Y of E`, the owners lines of 2.7, `RESULT monitor-run exit 0`.
- 2.7 and 3.4, THE PASSING RUN (operator, dev VM `debb`, kernel 7.2.6+deb14-amd64, lsm
  `...,bpf,ipe,ima,evm`, 2026-11-29 12:43Z, `sudo scripts/root-checks.sh --at c373ed3`, tree
  c373ed3 with 0 uncommitted paths; `== done rc=0`). Both tasks closed on it. It was the
  first load of the fixed owners iterator (956a244) and of the trace walk (3.1): the kernel
  accepted both. The lines that decide, as pasted:
  `RESULT dns-progtest PASS` (dns_query 9420, dns_answer 62785 verified instructions);
  `LOAD previous (snitchd dev): 200 short-lived clients (4 at a time) to 192.0.2.99:9 udp in
  1596 ms, all exited; decisions +200 (0 -> 200), event_lost +0 (0 -> 0)`;
  `RESULT api-check PASS` (failed steps: 0; A5 skipped, the operator writes);
  `LOAD this (snitchd dev): 200 short-lived clients ... in 1657 ms, all exited; decisions
  +200 (13 -> 213), event_lost +0 (0 -> 0)`;
  `api: row python /usr/bin/python3.14 -> 192.0.2.99:9 udp: trace of 8 level(s), cut:
  /usr/bin/dash › /usr/bin/dash › /usr/bin/xargs › /usr/bin/sudo › /usr/bin/sudo ›
  /usr/bin/dash › /usr/bin/sudo › /usr/bin/sudo … cut`;
  `screen: 5 program row(s), none titled unknown: /usr/bin/bash, python, hypr-rdp, go, curl`;
  `screen: the row of 192.0.2.99 shows a trace of 8 level(s)` (the same chain);
  `RESULT trace-check PASS`;
  `RESULT event-loss PASS: this build lost 0 of 200 events, the previous release 0 of 200`;
  `PASS  O1 owners iterator loaded: runs 3, bound 5 cookies`;
  `info  L1 the second client's own row (program python, python3 -> 127.0.0.1:41799 tcp):
  bytesSent 236 of the 20-byte line it sent: loopback egress IS counted here`;
  `PASS  O2 the accepted socket is named, origin inbound: path /usr/bin/python3.14, program
  python, bytesSent 5760`; `PASS  O3 the earlier socket is named, origin earlier: path
  /usr/bin/bash, program unknown, bytesSent 3540`; O4, O5 PASS; `PASS  O6 owner_miss is
  served: 1`; `PASS  O7 every path-less row is an unidentified row: 1 path-less row`;
  `RESULT owners-check PASS`; status counters: egress contracts all 0, dns contracts all 0,
  `"owners":{"available":true,"counters":{"bound":5,"runs":3}}`, hook active;
  `RESULT monitor-run exit 0 (0 = ended on its own after -duration)`.
  What the run settles: the OPEN question of 2.7 (loopback egress is counted on the VM, so
  the owners step's method holds). What it does not: the load is light (200 events, none
  lost by either build), so "not above the previous release" was met at 0 = 0 and says
  nothing about a heavy load; and the `LOAD previous` line prints `snitchd dev`, not the tag
  the previous build came from (a plain build has no version linked in), so the output
  alone does not show which release was compared. Both are limits of the step, queued.
- 5.1 (2026-12-05, d63a02e; four rounds, one reviewer who attacked each round; the pipeline's
  lint set green on the commit). The package
  `internal/tunnel` (carriers.go, proc.go, list.go, netns.go, resolve.go, listcheck.go: the
  split is forced by the 300-line cap). Three forgeries found in review and closed, each
  with a test: a listed path forged by a bind mount in a private mount namespace (the
  listed file must be the file the process runs), a tun descriptor of a device made in a
  private network namespace and passed over SCM_RIGHTS (a tun descriptor is evidence only
  when its device lives in the daemon's network namespace: `pidfd_getfd` +
  `TUNGETDEVNETNS`; this is a CONTROLLER DECISION that changes the design's evidence model),
  and a name entry forged by a host symlink or a user-mounted image (`RESOLVE_NO_SYMLINKS`;
  a name entry lists only a sealed file: root-owned, one link, not group- or other-writable,
  on a mount without nosuid). Departures from design.md: `Classify` takes a `Flow` with the
  pid (keying tun evidence on the executable alone would make every python3 a carrier);
  `Facts` has no `Note` (5.2's routes.go exposes its own); no `Carrier(exe)`.
  Surface for 5.2-5.4: `Class`/`Ordinary`/`Transport`; `Exe` (= `tunnel.Exe(rules.ExeKey)`);
  `Flow{Exe,Pid,Addr,Proto,Port}`; `Sources{Table,Identity,Resolve}`;
  `ProcReader{Root,Open,Now}` + `ProcTable`; `OpenHolder`; `ProcIdentity`; `ResolvePlain`;
  `Scan(Sources, List) *State` (a nil State classifies everything Ordinary);
  `State.Classify(Flow)`; `State.Facts() Facts{Carriers,Interfaces,Problems,Partial}`;
  `List`, `ParseList`, `LoadList`, `OpenList`.
  The real check has run only under mapped root (`unshare -rn`). OPERATOR RUN PENDING on the
  dev VM: `sudo env "PATH=$PATH" go test -tags root -count=1 -v -run SameNetns
  ./internal/tunnel` (creates `snitch<pid>` in the host namespace and a forged `tailscale0`
  in a child namespace; both go when the test closes them).
  LIMITS 5.3 MUST DOCUMENT in `docs/daemon.md` and honour in the daemon:
  1. An unprivileged daemon, or any daemon under Yama ptrace_scope 3, recognises no tun
     holder; a non-dumpable holder (OpenVPN after `--user`) needs CAP_SYS_PTRACE; then only
     listed programs are carriers.
  2. A carrier whose tun device lives in another network namespace (a container's own VPN)
     and processes in other mount namespaces are ordinary: they still double-count.
  3. Kernel WireGuard and OpenVPN DCO hold no tun descriptor and are never carriers (5.2's
     note names kernel WireGuard).
  4. Tailscale with userspace networking is a carrier only when listed; its DERP relay over
     TCP 443 stays ordinary unless listed `tcp`, which also marks its control plane.
  5. Ports 53 and 3478 are never transport; LAN peers are ordinary.
  6. Any user can attach to a host tun device with no owner or group and a free queue (a
     persistent device nobody holds, or a multiqueue one: `ip tuntap`, networkd `.netdev`
     without User=/Group= or with MultiQueue=) and is then a carrier for their own pid.
  7. While a check holds its duplicate descriptor (four system calls), a holder re-creating
     a single-queue device by name can get EBUSY (read from tun.c, untested).
  8. RUN THE SCAN OFF THE EVENT PUMP: a hostile holder can block the daemon's close or
     ioctl (rtnl lock, a lingering socket); one blocked system call is not bounded.
  9. Keep the last good state for a bounded time, so a row's class does not flip wholesale.
  10. Show `Facts.Partial`: the read stops at 2 s, 65536 /proc entries, 4096 descriptors in
      a process or 64 namespace checks; any user can force it; carriers beyond the cut are
      missing (errs toward ordinary).
  11. A carrier is known only after a scan: up to one interval late.
  12. A listed program whose exe shows "(deleted)" is not listed until it restarts; tun
      holders keep working.
  13. A root-made mount without nosuid is trusted as it shows; a path entry trusts its
      path (a directory a user can write decides what it lists); any user who runs a listed
      binary is a carrier by that binary's identity.
  14. Show the list's problems; they name lines, never the list's text. The lines that
      depend on running programs come and go: show them as observations.
  Queued from the review (suggestions, in `internal/tunnel`): resolve path entries once per
  list load or cache mountinfo per scan (each scan resolves up to 256 entries, each reading
  mountinfo); sort problems by line number with configuration problems first; a BPF
  task_file iterator could read a tun's device namespace without holding a reference,
  which would remove limit 7 (kernel work, not planned).
- 5.2 (2026-12-05, 11de105; two rounds, one reviewer; the lint set green on the commit). Files beside routes.go, forced by the caps:
  routelinks.go, rtnetlink.go, rtmsg.go and their tests. A tunnel interface is a link of the
  daemon's network namespace of kind `wireguard`, or kind `tun` with type IFF_TUN (a tap is
  not one); who holds it does not matter. "The route" is the kernel's answer to an
  RTM_GETROUTE lookup with no mark, source or interface, so the kernel applies the policy
  rules itself (observed here with tailscaled and an exit node: 1.1.1.1 answers `tailscale0
  table 52`). The cache is per destination address, not per prefix (task text and design
  amended): 2048 entries, 30 s, emptied on any route, rule or link notification; without a
  watcher no inner answer is reused. Misses are limited to 64 a second; over that the
  answer is not inner and is counted. Measured by the reviewer: a real lookup 20 us mean,
  0.3 ms worst of 2000; a cached `Via` 0.66 us. Link-local, multicast and broadcast
  destinations are not inner without a lookup. Flows routed into kernel WireGuard are
  marked inner; the note's claim that its transport passes outside the hooks is from the
  kernel source, untested on a host.
  Surface for 5.3: `Inner`; `State.ClassifyRoute(Flow, *Routes) Class` (transport wins; a
  carrier's own flow is never inner; nil State is Ordinary; nil Routes adds no inner);
  `Routes.Via(addr) (ifname, ok)`; `NewRoutes(RouteSources{Route: LookupRoute, Links:
  ReadLinks, Changed: <from RouteChanges()>, Now: time.Now})`; `Routes.Refresh()`;
  `Routes.Facts() RouteFacts{Tunnels, WireGuard, Note, Problems, OverBudget}`.
  LIMITS 5.3 MUST DOCUMENT AND HONOUR (beside 5.1's):
  1. PROMINENT: the class follows the route an unmarked socket of the daemon's uid would
     get. It is wrong for sockets using SO_BINDTODEVICE, IP_UNICAST_IF, IP_PKTINFO, a
     multicast interface, a mark, for uidrange rules and for multipath routes. A socket
     bound to the physical interface is labelled inner while its packets leave in clear.
  2. Inner says where the route leads, not who carries the traffic on: a tun holder (any
     user under 5.1's limit 6) can route IPv6 prefixes into its device with router
     advertisements (demonstrated in a private namespace). SEND THE INTERFACE NAME beside
     the mark so the clients can show it ("inner via tailscale0").
  3. With an exit node every public destination is inner.
  4. Over-budget lookups answer not inner; show `OverBudget`.
  5. `Refresh` runs off the event pump, periodically and on link change; a new tunnel's
     flows are inner only after the next one.
  6. Classify on every event, not once per entry. On the event pump a miss costs about
     20 us (at most 64 a second); a lost reply waits at most 300 ms; a blocked send has no
     bound.
  7. Kernel WireGuard's transport is not visible to snitch; OpenVPN in tap mode and DCO are
     not tunnels here.
  8. Flows from other network namespaces are classified by the daemon's routes.
  9. A carrier 5.1's state did not recognise (unprivileged daemon, partial scan) can have
     its own flows labelled inner; a carrier inside another tunnel is ordinary.
  10. Without a change watcher every inner answer costs a lookup (a problem in the facts).
  CONFLICT FOR THE OPERATOR, before increment 6: task 6.2 and design.md say inner addresses
  are "labelled instead of located". With an exit node every public destination is inner,
  so the map would be empty; and a mislabelled flow (limit 1) would hide where a cleartext
  connection went. Inner should not replace the location.
  Seen during this task, not caused by it: `internal/api` `TestEmitNeverBlocks` has a 1 ms
  wall-clock limit under -race and fails under load (11 of 60 with a fuzzer running, 0 of
  120 idle).
- 5.3 (2026-12-05, b595894; three rounds, one reviewer who planted bypasses each round; the
  lint set green on the commit). New files
  beside the boundary's, forced by the caps: `cmd/snitchd/tunnelscan.go`, `tunnelroute.go`
  and tests; outside the boundary: three count lines in `owners_status_test.go` (the tunnel
  job changes the pinned job counts). Wire: events and rows carry optional `tunnel`
  (`transport` | `inner`) and `tunnelVia` (the interface, only and always with `inner`;
  an inner answer whose interface cannot be named goes out ordinary); both absent when
  ordinary. The status gains `tunnels{carriers, held, interfaces, wireguard?, note?,
  holders, scanned, partial?, overBudget?, slow?, problems?}`; `snitchd status` prints
  `tunnels:` lines. `holders` reads `capabilities present` (not a proof that a check
  works) or `not checked: <reason>`. Row rule: a row has the class of its most recent
  event, an ordinary event clears it, a class change is a fresh event inside the dedupe
  window; bytes follow the socket's latest event's row. 7.7: the class is attached at one
  call in `events.go` (`emit(mark(withTrace(toEvent(...))))`) after the verdict was copied;
  guards: a behaviour test wired as `startup` wires the daemon (events, rows and the
  learned file identical with and without tunnel state), and source guards that pin, per
  function and transitively, who may name or reach the class. NOT caught by the source
  guards, stated in their comments: a call through a function value or an interface,
  reflection, searching an encoded line, a client of the API, wiring added in `startup()`
  itself or a job. Off the pump: a 2 s job only starts work; one scan, one link read and
  one route lookup at a time, each in its own goroutine; a complete scan is kept 60 s
  while newer ones fail or are partial; a scan older than 60 s marks nothing. Route lookups
  on the pump wait at most 20 ms each and about 50 ms a second in total; refusals count as
  `slow`. The classification runs only with the API on; the list is `/etc/snitch/tunnels`
  (no flag), missing is no error, wrong ownership is one problem and no carriers.
  All 24 limits of 5.1 and 5.2 are honoured or stated in `docs/daemon.md` (reviewer's
  mapping). Added limits, documented there: (a) rows are keyed by program, path, address,
  port, protocol and origin, not the executable's identity: a process that forges an
  unnamed carrier's path and sends to one of its peers shares the row, flips its class and
  has its bytes counted as transport while the carrier's event is the latest; (b) holders
  are keyed by pid: an exited carrier's pid stays a carrier until the next scan, up to 60 s
  under forced partial scans; (c) one socket carrying WireGuard, STUN, LAN peers or several
  peers books its bytes on the row of its latest event.
  FOLLOW-UP, not built (reviewer's advice): the executable's identity in the row key, or
  refusing to move a cookie onto a row set by another identity; it must be agreed with the
  owners rows. The implementer's smaller proposal (the row remembers who set transport)
  stops the flipping but not the byte booking.
  FOR 5.4 (controller decision): the question rule follows requirement 7.6 as written, not
  the task text's "merely observed": a transport question is skipped only when wire facts
  show this program was already allowed to reach this peer; otherwise it is asked.
  Proven by fakes only. OPERATOR RUN PENDING on the dev VM (needs tailscaled logged in to
  a tailnet with a reachable peer, no exit node, monitor mode): no `/etc/snitch/tunnels`;
  `snitchd status` shows carriers with `/usr/sbin/tailscaled`, `held tailscale0`,
  `interfaces tailscale0`, `holders capabilities present`, no `slow`, no `overBudget`, no
  problem with `not watched` or `has no recognised holder`; `curl` to a peer's 100.x
  address gives an event with `"tunnel":"inner","tunnelVia":"tailscale0"`; a tailscaled UDP
  event to a public address has `"tunnel":"transport"`; after `tailscale netcheck` its
  events to port 3478, port 53 and TCP 443 carry no `tunnel` key; verdict fields unchanged;
  `event_lost` unchanged. The step for `scripts/root-checks.sh` is not written.
- 5.4 (2026-12-05, a4fb637; three rounds, one reviewer; the lint set green on the commit).
  Outside the listed boundary, each approved: `internal/table/egress.go` (`Flow.Transport`
  and a sort tie-break), `internal/tui/overview.go` (the marker slot passed into
  `renderTableRow`, `tunnelPane`; 298 lines), `internal/tui/graph.go` (four one-line edits),
  `docs/tray.md`, `docs/frontends.md`, a test in `internal/tray`. Only the egress graph's
  numbers change with `v` (heading bytes and program count, sources, order, top ten, bars,
  rates, "+ N more", all from `table.Counted`); the overview's header has no byte totals and
  lists every row either way. Default: transport is not in the graph and the heading's third
  line reads `tunnel transport left out: 44K from tailscaled   v: include` (names when they
  fit, else a count; blank when the window holds no transport). With `v` each program's
  transport is its own source, `[transport]` or `[T]`. Round 1 was REJECTED for the same
  defect as 3.3: a mark cut the address at 80 columns (two peers rendered identically). As
  built: a row carries `[transport]` / `[via <if>]` / `[inner]` only when title and mark fit
  whole; otherwise an address row shows `T` or `I` in its empty arrow slot and other rows no
  mark; the pane names the class where it fits whole (remote line, traffic line, a free
  seventh line, else the mode line as `tunnel inner via tailscale0`) and cuts no line.
  Against a daemon without classes the screens are unchanged and `v` only sets a notice.
  QUESTION RULE, the OPERATOR'S RULING of 2026-12-05 (it reverses the controller decision
  recorded in the 5.3 note and follows design.md): `ask.From` skips an event whose class is
  exactly `transport` and whose verdict is `allow-monitor`; `deny-default` transport asks
  as ordinary in both scopes; inner, unknown and absent classes and rule-decided events are
  unchanged. The cost, stated in `docs/tray.md` and `docs/frontends.md`: connections a
  local program gets labelled transport through a documented limit raise no question in
  monitor mode; they stay listed and marked. The tray is the only caller of `ask.From`.
  Seen in a pseudo-terminal against a stand-in daemon at 80x24; NOT against a real tunnel.
  Left for the operator: the letter `I` can read like a tree line beside `│` in some fonts.
- INCREMENT 5 CLOSED 2026-12-05 (5.1 to 5.4). Waiting on the operator, none ticked off:
  the root test of 5.1 (`sudo env "PATH=$PATH" go test -tags root -count=1 -v -run
  SameNetns ./internal/tunnel`), the 5.3 root step (needs tailscaled logged in to a tailnet
  on the dev VM; not written into `scripts/root-checks.sh`), and a look at a real tunnel in
  the terminal UI. Follow-ups queued: the executable's identity in the API row key (the
  shared-row forgery); `internal/tunnel` resolving path entries once per list load and
  sorting problems by line number; the api guard keying functions by receiver; the
  load-sensitive `internal/api` `TestEmitNeverBlocks`. Decision before increment 6: inner
  must not replace a destination's location (6.2), or the map is empty with an exit node.
- INCREMENT 5, AFTER ITS CLOSE (2026-12-05 to 06; each item reviewed before the push).
  Follow-ups from the task reviews (25dae1a, 7550243, b499ca0, 4e60e23): a tunnel scan reads
  the mount table once (`rules.ScanIdentity`, used by the tunnel scan only; rule loading
  still uses `FS.Identity`, shown identical to before by a differential over 276 real
  paths, 5,796 table and path pairs and 1.44M fuzz runs); 259 reads per scan became 1 with
  256 path entries. No cross-scan cache: mount ids are reused. New residual, in the code's
  comment: a mount unmounted during a scan whose id is reused answers with the old device;
  it can change a carrier or a count in the display, never a verdict. Tunnel list problems
  are ordered configuration first, by line number, then observations. Both class-reader
  guards (`internal/api`, `cmd/snitchd`) no longer lose a second function of one key.
  The root step (c6c2bc8, 65a6d8b, 3ef8f4c, 9803e07, 5bd27aa, 1e3446a, 7d3c5a9, e453f1b,
  a92e505, a599c65; five review rounds, one reviewer; lint set green on a599c65):
  `scripts/tunnel-check.sh`, called from `scripts/root-checks.sh`, monitor mode only.
  T1 the SameNetns root test as root, its host-namespace interfaces seen created and gone.
  T2 the `tunnels` status (passes with no tunnel). T3 a synthetic tun the script makes
  (`snitcht<n>`, the kernel picks the name; address 198.51.100.1/32 and route
  198.51.100.0/24 only; a root python3 helper holds it): the helper sends nothing until the
  status's `held` and `interfaces` name the device, then every later event is judged: its
  UDP to .7:41641 transport, its :53 and :3478 unmarked, another program's connect to .9:9
  inner via the device the kernel routes it through, verdicts equal to a control sent
  before the device existed, `slow`/`overBudget` 0, `event_lost` unchanged, rows classed.
  T4 Tailscale when tailscaled holds `tailscale0` (skip line otherwise; with an exit node
  T3.5 is inner via `tailscale0` and does not exercise the synthetic device). T5
  `tui-check.sh --tunnel`: row marks, pane class, the graph line before and after `v`. T6
  device and routes gone. The run of the build under test is 180 s. The step deletes only
  what it made (name and ifindex from the helper's `created` line), ends only processes
  matching pid, executable, uid and start time, and refuses when the prefix is in use
  (route, address or policy rule). The RESULT line names what was skipped or not asserted.
  Selftests (26 hand-written cases, each held to its failing check ids; the owners
  selftest, which nothing ran before) run under `go test ./...`.
  DEFECTS OF `root-checks.sh` FOUND BY THE REVIEWS, some older than this step, now fixed:
  (1) Ctrl-C or TERM ran the cleanup and the script went on; (2) HUP and a closed output
  pipe (`| tee` after a dropped session) ended it with NO cleanup: the production service
  stayed stopped; (3) the cleanup wrote the kill switch back to 0 unless it had read a 1
  at the start, so it could clear a kill switch the operator set during a run (fail-safe
  4; since 2026-11-25). As built: INT, TERM, HUP and PIPE end the script through `restore`,
  which ignores further signals, ends the run's daemons, starts the service (bounded,
  loud line if not confirmed), reads the kill switch, and only then writes; the kill map
  is NEVER written by the checks (no daemon version writes or resets it either: read at
  HEAD, v1.3.0, v1.0.0, v0.4.0), a change during the run is reported and left. Not
  coverable: SIGKILL of the script (the service stays stopped until `systemctl start
  snitchd` or a reboot). `api-check.sh` and `tui-check.sh` clean up on the same signals.
  The last commit (a599c65: the kill-switch read moved after the service start; a header
  line) is the controller's, applied from the reviewer's two optional points and checked
  by syntax, shellcheck and the selftests only.
  NEVER RUN FOR REAL: real root, real sudo's signal relay, real `bpftool` output (the
  kill-switch parser was written from bpftool's source), a real daemon, a real tunnel, the
  TUI check against a real daemon. OPERATOR RUN PENDING, over a remote session inside tmux:
  `cd ~/Source/snitch && git pull && tmux new -s root-checks`, then `sudo
  scripts/root-checks.sh --at a599c65 2>&1 | tee ~/root-checks.log`. It closes the root
  test of 5.1, the root step of 5.3 (Tailscale part only where tailscaled is logged in)
  and the look at the marks in the terminal UI. If it fails, look first at T5's lines from
  `tui.log`, then T3.1's tunnels line and held wait, T3.8's bytes, T2.3's problems, and the
  `== restore` line with the two kill-switch readings.
  Still queued: the executable's identity in the API row key (the shared-row forgery).
- THE SHARED-ROW FIX (2026-12-06; e7bf336, c03f01f, b6233d4, 35593e2 and the controller's
  three one-line wording fixes; two review rounds, APPROVED). A row of a program outside
  the rules file is keyed by the identity the kernel put on the event as well (new optional
  wire fact `exe`, `major:minor:inode`, opaque; on events and rows of program `unknown`
  only). Configured programs carry none and stay joined under their name. The bind-mount
  forgery of the 5.3 note now yields two rows; the forger's bytes count on its own row as
  ordinary. Clients key on `exe`; the terminal UI numbers same-titled rows ` #1`, ` #2`
  (the number only tells them apart: its order follows the identity string, which a
  process can steer) and the pane shows `exe <id>` where it fits whole. Honest splits: a
  package upgrade's old and new file, two containers with one path text. An OLD client
  with a new daemon shows one of two such rows (accepted: it arises only where the old
  daemon merged them; daemon and clients ship at one version). For the release note: rows
  of programs outside the rules file gain the optional `exe` fact and may appear as two
  rows where they were one; front ends should key rows by it; a terminal UI started before
  the upgrade must be restarted. Still possible: running the carrier's own file; a question
  that looks like another program's (keyed by path; the rule written lands on the real
  file, so a Block cuts the real program); the identity collisions below.
- SECURITY, PRE-EXISTING, NOT FIXED (found by the reviewer of the shared-row fix; roadmap
  item `identity-subvolume`). The kernel program reads `exe->f_inode->i_ino` and
  `i_sb->s_dev` (bpf/snitch.bpf.c, about lines 446 to 452) and looks the pair up in the
  `programs` map; the daemon fills the map the same way (internal/rules/identity.go, about
  lines 80 to 95). On btrfs all subvolumes share the superblock device and each numbers its
  inodes anew. Attack: (1) a local unprivileged user reads a configured executable's inode
  number with stat; (2) in a subvolume of the same filesystem (one they can write to, such
  as `@home` beside `@`, or a fresh one from `btrfs subvolume create`), they create files
  until one has that number; (3) they copy their binary into it and run it; (4) the kernel
  maps the process to the configured program. Gain in enforce: that program's allow rules,
  including by name. In monitor: traffic labelled and logged as that program with
  `allow-rule`, unasked by the tray. Exposed: a host where a configured executable is on
  btrfs and a local user can create files on the same filesystem (the default layout of
  Fedora and openSUSE; Debian and Ubuntu when installed on btrfs). Also an overlayfs over
  several filesystems without `xino`, and a reused inode number. Verified: the keying in
  the code; in the kernel source, unrestricted subvolume creation and per-subvolume inode
  counters; the overlayfs collision, reproduced unprivileged. Inference, never run: the
  shared superblock device (the project's own resolver relies on it), reaching a chosen
  inode number, the bypass end to end. Fixes seen: the subvolume in the identity (kernel
  C through CO-RE with btrfs BTF, `STATX_SUBVOL` in the daemon; bindings, verifier, root
  tests, a fallback without btrfs BTF); a warning in `snitchd check` and the status for
  executables on btrfs or such an overlay (cheap, closes nothing); refusing to resolve
  rules there (breaks honest btrfs hosts); keeping user-writable space off the filesystem
  of the configured executables.
- INCREMENT 4, FIRST THREE TASKS (2026-12-05; each implemented by one agent, reviewed by
  another, two rounds each).
- 4.1 (507c4cc, 0d77f60, f96f331). `internal/conf` reads `terminal` (a TOML list of strings,
  no default, nil = unset; at most 32 elements of 4096 bytes, no control characters; never
  split or expanded), `temporary` (15m) and `snooze` (10m) (whole seconds, 1m to 24h),
  `charset` (`auto` | `ascii`); a file over 256 KiB fails. `ask.NewQueue(period)`; the zero
  Queue keeps 10 minutes, so the tray is unchanged. CONTROLLER DECISION after the first
  review (a legacy file with `terminal = "foot ..."` as a string, or `snooze = "1d"`, made
  `snitch` and `snitch default allow` exit 2, where 1.3.0 documented these keys as
  ignored): EACH VERB REJECTS ONLY THE KEYS IT USES. A refused question key keeps its
  default and its problem is recorded: `cfg.Problem(conf.KeyTerminal | KeyTemporary |
  KeySnooze | KeyCharset)`. FOR 4.5 AND 4.6: a verb that uses a question key refuses on
  that key's Problem; `watch` given `-terminal` does not consult the configured terminal;
  without it, a terminal with a Problem is the cannot-start case of requirement 4.10 with
  the Problem as the reason; the argument list is passed to exec unchanged, never through
  a shell, copied before appending, and printed through `internal/clean`. Exception, in
  the code's comment: a value TOML itself rejects (an integer beyond 64 bits, an
  impossible date) still fails Load. FOR 4.10: `docs/tui.md` (near lines 136 and 144) and
  `docs/parity.md` (115 to 119) still say these keys are ignored; both are 4.10's to fix
  (its boundary gains `docs/parity.md`). FOR 6.8: a bad `charset` is shown by the terminal
  UI as a one-line notice, not refused.
- 4.7 (13cb7aa, 6eb7606, e05a180). On a rules-changed line the tray closes the open note,
  settles it Failed (so it is not held off), drops the waiting questions, writes nothing.
  ADDED on the reviewer's advice: after an Allow or Block the tray opens no question until
  the reload that answer causes has arrived (a hold ended by the rules-changed line, an
  error reply, the daemon's loss, or a tick 5 s after the send); without it the next
  question appeared for up to 2 s and vanished after every answer. Outside the listed
  boundary: one field in `internal/tray/model.go`, a sentence in `docs/tray.md`, tests.
  DESIGN AND TASK DISAGREE, left as built: design.md (about lines 52, 206, 262, 450) says
  the tray closes a note whose key a rule now covers (`table.Cover`); the task says any
  rules-changed line, and the state line carries no rules. Bring design.md in line in 7.1.
- 4.8 (390b6a4, 5b57e6d). `packaging/hyprland/snitch.conf` (0.53 to 0.56; checked with the
  installed Hyprland 0.53.3 `--verify-config`) and `snitch.lua` (0.57 on; checked against
  Hyprland v0.57.2's source, never run), `waybar-snitch.jsonc`. THE COMMAND LINES 4.5 AND
  4.6 MUST ACCEPT: the watcher `/usr/bin/snitch watch -terminal foot --app-id=snitch-ask
  -e` (everything after `-terminal` is the terminal's argument list, so `-terminal` cannot
  be a plain Go string flag: `--app-id=...` would be an undefined flag; a watch flag
  written after it becomes part of the terminal's arguments), and the question `foot
  --app-id=snitch-ask -e /usr/bin/snitch ask` with no arguments. Keys SUPER+N (the
  question) and SUPER+SHIFT+N (the terminal UI). The Lua header tells users to include the
  file with `pcall(require, ...)`: a plain require of a removed file stops the rest of a
  0.57 configuration. CONTROLLER DECISION FOR 4.5: `snitch ask` with nothing pending, on a
  terminal, says so and waits for a key before it exits (foot closes with its child, so
  the message would never be seen). Never run in a live session: every line of the Lua
  file, the binds and the rule at runtime, the Waybar include: host check 7.3. Seen beside
  it, not changed: `desktop/snitch-tray.desktop` has `Exec=snitch tray` while `docs/tui.md`
  claims the absolute path. Queued: the snippet test's "cannot read this command" message
  should name the readable forms.
- IDENTITY WARNING, the interim measure for roadmap item `identity-subvolume` (2026-12-05;
  8a7cc65, efefbd6, 631a83c, 90c9ae4; two review rounds; not a task of this spec). When an
  executable of the rules file is on btrfs, or on an overlayfs whose layers can collide
  (`xino=off` over several filesystems: "can"; `xino` unstated, a layer on btrfs or on
  another overlay, layers not in the daemon's mount table: "may"), `snitchd check` warns on
  stderr (exit status and stdout unchanged), the daemon logs it at startup and when a
  reload changes it, and `snitchd status` and the API status carry it (`identity`). The
  detection runs AFTER the maps are applied, outside the reload lock, with a one-second
  budget; the reviewer's differential over six mount tables showed identities, every map
  put, and `check`'s exit status and stdout identical with it on and stubbed. Not
  detected, and documented so: bcachefs (unexamined), fuse-overlayfs and user-owned FUSE,
  a reused inode number. Nothing in the terminal UI. The last commit (90c9ae4: the Fedora
  and openSUSE sentence as their own documentation describes the layouts, "when a reload
  changes them", a deterministic order of a program's entries) is the controller's, from
  the reviewer's wording, checked by the package tests and the gate only. The weakness
  itself is NOT fixed. Seen under load, unrelated: `TestHostSocketTableReadsTheHostsTCPSockets`
  failed twice during a reviewer's mutation runs.
- 4.2 (2026-12-05; ef94e45, cc39d0b; one review round, APPROVED; push the two together).
  Wire: `api.Request.TTL string` (`ttl`, a duration in whole seconds, 1m to 24h inclusive;
  `api.ParseTTL`, `api.TTLMin`, `api.TTLMax`; fixed error texts; `null` and `""` refused;
  refused on every request other than `rule.add`); the bounds equal `internal/conf`'s,
  pinned by a test (neither package may import the other). `api.TTLSince = "1.4.0"` and
  `api.AcceptsTTL(version)`: numbers after an optional `v`, a `-` or `+` suffix ignored,
  `dev` and anything unreadable count as OLDER (so a plain `go build` daemon is never
  offered temporary answers: host checks need `-ldflags -X main.version=v1.4.0`).
  `rules.MergeTemporary(base, overlay, temporary *rules.File)`, source name
  `rules.SourceTemporary = "temporary"`; `merge.go` byte-identical to before; the
  reviewer's differential (17 fixtures, three kinds of empty source) showed the merged
  file, errors, `Resolve` and `Encode` identical without temporary rules. `api.Status.
  WriteGate` (`writeGate`) declared, never set, pinned by a source guard.
  TWO WAYS A TEMPORARY REQUEST COULD BECOME A PERMANENT RULE, both found in this task:
  (1) the codec accepted `ttl` while the daemon's write path ignored it: closed by
  cc39d0b (`apiRuleEdit` refuses a `rule.add` with `ttl`: "ttl: this daemon does not keep
  temporary rules yet"); 4.3 replaces the refusal with the store. (2) A RELEASED daemon
  (v1.3.0) IGNORES the unknown field (plain json.Unmarshal); design.md line 426 says old
  daemons reject unknown fields, which is false (fix in 7.1). The only protection is the
  client rule in `docs/frontends.md`: send `ttl` only when the daemon's version, read on
  the same connection that sends the `rule.add`, is at least `TTLSince`.
  WHAT 4.3 MUST DO (reviewer's list): refuse a second temporary rule on an overlapping
  key, or replace it and extend its deadline, before writing (two temporary rules with one
  key make the merge fail, and a failed merge keeps the previous rules on reload); make
  both writers validate with `MergeTemporary` (the overlay's `writeOverlay` validation
  uses `Merge` only today); decide where ad-hoc path programs live (one declared in both
  places breaks the merge); if only the temporary layer fails to merge, fall back to
  `Merge(base, overlay)` and log: startup must never drop the overlay because of a
  temporary rule; pass a non-nil temporary source (nil panics by contract); work from the
  parsed Duration, not the client's raw string (`ParseTTL` accepts every Go duration form
  with a whole-second value); make `ruleRemove` handle the source `temporary` (today it
  would answer "edit temporary"); remove cc39d0b's refusal. A narrow temporary rule
  replaces a whole permanent rule that shares a key, as the overlay does: a temporary
  tcp/443 allow over a `442-443` deny frees 442 too until expiry: refuse a temporary allow
  that would shadow a wider deny, or document it. FOR 4.4: show temporary rules as their
  own class in `table/cover.go`; keep any `WriteGate: true` fixture in `_test.go` files.
- 4.3, NOT STARTED IN CODE (2026-12-05, 20:30): an implementer was given 15 minutes, judged
  rightly that ten fail-safe properties with tests do not fit, committed nothing and left a
  design. The controller ratifies it as the starting point for the next attempt (to be
  reviewed like any task): the state file is `/var/lib/snitch/temporary.json` (design.md),
  a JSON list of rule fields with `until` in RFC 3339 UTC, mode 0600, written by temporary
  file and rename in the same directory (the pattern of `internal/trial` `writeAtomic`),
  read only when it is a regular file owned by root and not writable by group or others;
  any failure of the file moves it aside as `temporary.json.corrupt-<unix time>` with one
  log line and is never fatal; a record that does not parse, has no `until`, or has `until`
  beyond now plus the maximum time-to-live is DROPPED. The deadline is wall clock, read
  through the reloader's clock seam: a forward step expires early (back to the permanent
  rules), a backward step is capped by the "beyond now plus 24h" rule. Write path: a
  second temporary rule on the same key replaces the first and takes the new deadline
  (the reply says so); every write, temporary and permanent, is validated with
  `rules.MergeTemporary` over the current three sources before anything is written, with a
  fixed error for an overlap; a temporary allow that would remove a permanent deny wider
  than its own keys is refused; a path program declared by a temporary rule lives in the
  store only, and `editProgram` looks at both places. Merge call: `MergeTemporary(base,
  overlay, store)` with a non-nil store; if only that fails, `Merge(base, overlay)` and one
  log line. Expiry: a job under the one runner with a tick of a few seconds drops rules at
  or past their deadline, rewrites the file, and reloads (the usual rules-changed line);
  a failed rewrite still drops the rule in memory, and the next start drops it by its
  deadline; rules past their deadline at start are dropped before the first load.
  `rule.remove` of a key held both as temporary and in the overlay removes the temporary
  one and the reply names the source. The rules listing gains no field for the deadline
  (design.md gives it none). Remove cc39d0b's refusal, its test, and the sentence and
  example in `examples/api.md`. Files the caps will force beside the boundary:
  `cmd/snitchd/temporary_store.go`, `temporary_check.go`. Give the implementer the time
  the task needs; do not time-box it.


- 2026-12-18, tasks 4.3–4.6 and 4.10. The daemon keeps temporary rules separately
  in `temporary.json`, reloads on a two-second tick and rejects overlaps that
  would discard other deny keys. The table labels the temporary source. On
  broken permanent files, expiry uses the last good permanent snapshot.
  The terminal uses a single connection for version negotiation and writes,
  refreshes coverage after lost state lines, and starts the key guard at first
  render. The watcher runs one child, retries failed launches and uses an
  advisory lock. No write gate is advertised. Tests include a pseudo-terminal,
  a stand-in daemon and a stub terminal. The test scripts use isolated state.
  The full Go race suite, vet and architecture caps passed.

- 2026-12-18, tasks 4.9, 7.1 and 7.2. Isolated local tag v1.4.0 at fbb785e
  for verification only. No release published. The three debs and their
  checksums passed assembly and verification. Both Ubuntu 26.04 and Debian
  Forky passed all 15 smoke groups, including the version refusal, coexistence
  and independent removal in group 14. Lintian passed with the native-package
  changelog filename warning. Dagger lint-all passed, including the pinned
  bindings comparison. The API reference test checks request headings and
  optional field names. TTLSince matches the candidate. TestMain disables
  the owner iterator in daemon unit tests. Go formatting, vet (default,
  root and live tags), race tests and caps passed. Repeat release checks
  after increment 6. The operator session checks in 7.3 remain open.
