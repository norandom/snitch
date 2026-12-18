# Agentic SDLC and Spec-Driven Development

Kiro-style Spec-Driven Development on an agentic SDLC

## Project Context

### Paths
- Steering: `.kiro/steering/`
- Specs: `.kiro/specs/`

### Steering vs Specification

**Steering** (`.kiro/steering/`) - Guide AI with project-wide rules and context
**Specs** (`.kiro/specs/`) - Formalize development process for individual features

### Active Specifications
- Check `.kiro/specs/` for active specifications
- Use `/kiro-spec-status [feature-name]` to check progress

## Development Guidelines
- Think in English, generate responses in English. All Markdown content written to project files (e.g., requirements.md, design.md, tasks.md, research.md, validation reports) MUST be written in the target language configured for this specification (see spec.json.language).

## Minimal Workflow
- Phase 0 (optional): `/kiro-steering`, `/kiro-steering-custom`
- Discovery: `/kiro-discovery "idea"` — determines action path, writes brief.md + roadmap.md for multi-spec projects
- Phase 1 (Specification):
  - Single spec: `/kiro-spec-quick {feature} [--auto]` or step by step:
    - `/kiro-spec-init "description"`
    - `/kiro-spec-requirements {feature}`
    - `/kiro-validate-gap {feature}` (optional: for existing codebase)
    - `/kiro-spec-design {feature} [-y]`
    - `/kiro-validate-design {feature}` (optional: design review)
    - `/kiro-spec-tasks {feature} [-y]`
  - Multi-spec: `/kiro-spec-batch` — creates all specs from roadmap.md in parallel by dependency wave
- Phase 2 (Implementation): `/kiro-impl {feature} [tasks] [--review required|inline|off]`
  - Without task numbers: autonomous mode (subagent per task + independent review + final validation)
  - With task numbers: manual mode (selected tasks in main context, still reviewer-gated before completion)
  - `--review off` skips task-local review; use it intentionally and keep `/kiro-validate-impl {feature}` as the final quality gate
  - `/kiro-validate-impl {feature}` (standalone re-validation)
- Progress check: `/kiro-spec-status {feature}` (use anytime)

## Skills Structure
Skills are located in `.claude/skills/kiro-*/SKILL.md`
- Each skill is a directory with a `SKILL.md` file
- Skills run inline with access to conversation context
- Skills may delegate parallel research to subagents for efficiency
- Additional files (templates, examples) can be added to skill directories
- `kiro-review` — task-local adversarial review protocol used by reviewer subagents
- `kiro-debug` — root-cause-first debug protocol used by debugger subagents
- `kiro-verify-completion` — fresh-evidence gate before success or completion claims
- Use skills explicitly requested by the user and skills relevant to the task's domain, including design, accessibility, and UX.
- Select skills from their descriptions or metadata first, then read only the selected skills and the references needed for the task.
- Follow explicit host and project rules and retain required workflow checks. Do not skip relevant skills just because the task is small.

## Development Rules
- 3-phase approval workflow: Requirements → Design → Tasks → Implementation
- Human review required each phase; use `-y` only for intentional fast-track
- Keep steering current and verify alignment with `/kiro-spec-status`
- Follow the user's instructions precisely, and within that scope act autonomously: gather the necessary context and complete the requested work end-to-end in this run, asking questions only when essential information is missing or the instructions are critically ambiguous.

## Steering Configuration
- For spec and implementation work, load the core steering files below from `.kiro/steering/`. Reuse current context rather than rereading unchanged files.
- Load additional steering only when required by project rules or relevant to the task.
- Default files: `product.md`, `tech.md`, `structure.md`
- Custom files are supported (managed via `/kiro-steering-custom`)

# snitch

Little-Snitch-style egress control for Linux, open source, eBPF. Two binaries, one repo:

- `snitchd` (root, Go + BPF C): decides at `connect()` / unconnected `sendmsg()` inside the kernel
  (BPF LSM hooks), keyed by the program's executable (inode + device) and the destination.
- `snitch` (user, Go): Bubble Tea TUI (`overview` default, `egress`), one-shot `status` and
  `default` verbs (`snitch default deny|allow [--keep]`), `-version`, and `tray` (the KDE
  tray: one StatusNotifierItem with seven drawn state icons, a facts menu, questions with Allow
  and Block through the daemon's `rule.add`). See `docs/tui.md`; alert popups (`watch`/`ask`)
  and process tracing return with `popups-trace`.

Started as part of github.com/norandom/hyperland-forky-worker-vm (a Hyprland thin client over
RDP). That repo deploys releases of this one pinned by sha256 (`group_data/all.py`:
`snitchd_enabled`, `snitchd_version`, `snitchd_sha256`, `snitchd_learn`; `tasks/snitchd.py`);
Little Snitch and its legacy client were retired on 2026-10-11, snitchd watches egress.

## Fail-safes: design constraints, not options

Deny by default with Little Snitch cut RDP and SSH once (2026-10-09, reboot + Proxmox console).
Never again:

1. Egress decisions only. Nothing decides on `accept()` or inbound traffic; inbound RDP and SSH are never in scope. The DNS tap reads answers addressed to this host's own sockets, alters nothing, and can only add allow entries.
2. The local network (RFC 1918, link-local, loopback, fc00::/7, fe80::/10, ::1) is allowed
   inside the BPF program, not by a rule anyone can delete.
3. Heartbeat: the daemon writes a timestamp into the pinned `control` map every 2 s; stale for
   15 s (daemon wedged) or absent (daemon not started) means allow everything. Links are not
   pinned: a dead daemon detaches the programs.
4. Kill switch, usable from a serial console as root, no network or daemon needed:
   `bpftool map update pinned /sys/fs/bpf/snitch/kill key 0 0 0 0 value 1 0 0 0`
   (`value 0 0 0 0` to clear). A restart must keep it until cleared.
5. Deny mode only as a timed trial with a boot revert (`/var/lib/snitch` deadline +
   `systemd/snitchd-trial-boot.service` running `snitchd end -at-boot`).

Never switch a mode or deploy anything that can cut the user's RDP session without asking;
test on this VM with `-duration`, and the kill switch reset in a trap.

## Layout and commands

- `bpf/snitch.bpf.c` the program; `bpf/dns.bpf.c` the DNS tap (its own bpf2go object `Dns`,
  `-mcpu=v3`, shares the `rules` trie by map replacement; root tests: `sudo scripts/dns-progtest.sh`);
  `bpf/contract.h` the contracts (`CONTRACT_SIZE` / `_OFFSET` / `_CONST` at build time;
  `CONTRACT(cond, counter)` at run time counts, the call site allows or passes, never denies);
  `bpf/rules_abi.h` the one definition of the `rules` trie key and value, both programs
  include it; `bpf/vmlinux.h` CO-RE types, included via `-isystem` (regenerate on a new kernel:
  `sudo bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h`)
- `internal/bpf/` bpf2go output, committed (`go build` needs no clang). Regenerate after editing
  the C, the headers or the cflags in `gen.go` (extended warnings, `-Werror`):
  `scripts/bindings-regen.sh --docker --write` (pinned debian image, clang 21.1.8, libbpf 1.7 from its dated snapshot;
  host `go generate ./internal/bpf/` needs the same — Ubuntu's libbpf 1.6.3 fails). New C
  structs the Go side needs: add `-type <name>` in gen.go, a
  `const struct x *unused __attribute__((unused));` so the type lands in BTF, and size/offset
  contracts. A struct must not share its name with a map (bpf2go: "found multiple types").
- The compiler only observes in the pipeline: `dagger call bindings` regenerates in the pinned
  image and compares byte for byte (lint.yml `linters` job, skipped on tags); artifacts never
  come from it, releases ship the committed bindings. Pin: top of `scripts/bindings-regen.sh`,
  equal to `imageBindings` in `.dagger/pins.go`. Fuzz (no root): `scripts/fuzz.sh -t 60s
  [substring]`, or `dagger call fuzz --duration 30s` (never a gate). Before a release:
  `dagger call rugged --fuzz-duration 30s`, then `sudo scripts/root-checks.sh --at <rev>` on
  the dev VM (DNS root tests with the hostile-input corpus, the tunnel root test of
  `internal/tunnel`, bounded monitor run, api-check, the owners check of
  `scripts/owners-check.sh`: the owners iterator's first load and the two origin rows; the
  tunnel check of `scripts/tunnel-check.sh`: a synthetic tunnel in 198.51.100.0/24 marked
  transport and inner (via `tailscale0` with an exit node) with verdicts unchanged, its flows
  started only once a process scan holds the device, the TUI's marks, Tailscale's tunnel when
  tailscaled holds `tailscale0`; never enforce). `go test ./...` replays both checks over
  hand-written API replies in the daemon's shapes (`scripts/selftest_test.go`). See
  `docs/c-hardening.md`.
- `cmd/snitchd/` the daemon. Imports `internal/lsm` (stdlib + `internal/contract` only; probes
  `/sys/kernel/security/lsm`, kernel build config, and GRUB config). Build + try:
  `go build -o /tmp/snitchd ./cmd/snitchd && sudo /tmp/snitchd -mode monitor -duration 10s`.
- `packaging/` the deb inputs of the base package `snitch`: `control` (no `Depends`,
  `Recommends: bpftool` only), `conffiles`, `lintian-overrides`, GRUB drop-in (`grub-snitch-lsm.cfg`),
  `lsm-cmdline.sh` helper, and `postinst.sh`/`postrm.sh` (runs `update-grub` on configure and removal; enables snitchd + trial-boot at boot on fresh
  install, restarts a running snitchd on upgrade, `prerm` stops and disables on remove).
  `packaging/kde/` holds the KDE package `snitch-kde`: `control` (Depends `snitch (= version)`,
  Recommends a session bus, Suggests Plasma; the tray's autostart entry as a regular file and
  its launcher entry, no maintainer script) and its `lintian-overrides`; `packaging/hyprland/`
  follows with desktop-split increment 4. Every package is one row of the package table in
  `.dagger/deb.go`, built by one function; lintian runs once per package file in the smoke.
  `packaging/*.sh` is checked by `shellcheck` alongside `scripts/*.sh`.
- `cmd/snitch/` the user binary: `snitch` (overview TUI), `snitch egress`, `snitch status`,
  `snitch default deny|allow [--keep]`, `snitch api [-api PATH] [-follow] [LINE...]` (a
  pass-through to the daemon's API, the base of `docs/frontends.md`), `snitch tray [-api PATH]
  [-ask all|enforce] [-operator-file PATH]`, `snitch -version`; see `docs/tui.md`. One-way
  package layers: `internal/term`
  isolates Bubble Tea v2 / Lip Gloss v2 over pure `internal/tui`, `internal/table`, and
  `internal/clean`; `internal/sni` isolates session D-Bus over `internal/tray`; both share
  `internal/client` and `internal/ask`, which import `internal/api` types only. Build to
  `snitch` or `/tmp/snitch` (`go build -o /tmp/snitch ./cmd/snitch`).
- Go module `github.com/norandom/snitch`; deps: cilium/ebpf v0.22, x/sys,
  github.com/godbus/dbus/v5 v5.2.4 (the tray's session bus, `internal/sni` only; BSD-2-Clause,
  pure Go, no cgo, so the static builds stand — `release.yml` also ships `snitch-linux-amd64`
  built from `./cmd/snitch`). Lint: `gofmt -l .`,
  `go vet ./...`; CI (`.github/workflows/lint.yml`): fmt, go, shellcheck (`scripts/*.sh`, `packaging/*.sh`),
  actionlint (plus golangci, cppcheck, bindings). Commit as `git -c user.name=marius -c user.email=wishinet@gmail.com commit`.
  Before every push: no secrets in the diff.
- Docs by audience: `README.md` is for the Linux user (what it does, install from the deb,
  use, trial, rules, fail-safes) and indexes `docs/` by concern; reference material lives in
  `docs/daemon.md` (running `snitchd`, service, trial verbs, names, API), `docs/tray.md`
  (the tray), `docs/tui.md` (TUI and user verbs), `docs/development.md` (build, checks,
  release). Keep developer and operator detail out of the README; put it in `docs/` and link it.
- Rule maps (see the C): `programs` hash (exe inode+dev -> program id), `rules` LPM trie
  (prefixlen | program | family | proto | port | addr[16] -> rule_val {verdict 1 allow / 2 deny,
  rule id}; 0 = any for program/proto/port), `control` array (heartbeat_ns, mode 0 monitor /
  1 enforce, flags bit 0 = want exe path in events), `kill`. Events carry the rule id and the
  exe path (bpf_d_path via the bpf_get_task_exe_file kfunc, Linux >= 6.12; only for unknown
  programs or with the flag).
  Lookup order: program-specific then any-program; exact proto+port, proto, any.

## Status (2026-10-11) and next steps

Works on Debian forky 7.2 (BPF LSM active): attach, heartbeat, mode, local-net classification,
IPv4/IPv6/v4-mapped, TCP + UDP (connect and unconnected sendmsg), events with verdicts.
Done since (spec `rule-loading`, 2026-10-10, see `.kiro/specs/rule-loading/`): rules file
(`examples/rules.toml`, `-rules`) resolved to inode + superblock device via mountinfo and
loaded into the maps, reload on change / exe change / SIGHUP, learning mode (`-learn`, writes
`-learned`), events with program name and rule, enforce only bounded (`-mode enforce` needs
`-duration`); `scripts/enforce-test.sh` passed 16/16 on this VM with the serial console open;
`scripts/fail-open.sh` is the console recovery. Needs Linux >= 6.12 (kfuncs in the C).
Spec `persistent-trial` (2026-10-10, see `.kiro/specs/persistent-trial/`): `systemd/snitchd.service`
plus the boot-revert oneshot, the daemon follows the trial and kept files under `/var/lib/snitch`
when started without `-mode`, the verbs `snitchd trial | keep | unkeep | end | status`; validated
GO 2026-10-11. Spec `deploy-service` (2026-10-11, see `.kiro/specs/deploy-service/`): release
`v0.2.0` (`.github/workflows/release.yml` on a `v*` tag: lint, static build, `snitchd` +
`snitchd.sha256` assets; `snitchd -version`, `snitchd check -rules F` without root), deployed on
this VM by the VM repo's `tasks/snitchd.py` (switches `snitchd_enabled`, `snitchd_learn`; pins
`snitchd_version`, `snitchd_sha256`; rules at `files/snitchd/rules.toml` → `/etc/snitch/rules.toml`,
18 programs, 13 rules, domain rules deferred as comments). The service runs from boot in monitor
mode; `sudo scripts/deploy-check.sh [--trial]` verified it incl. a reboot and a 2-minute trial.
Open there: the learning run after a working day (task 4.5).
Spec `daemon-api` (2026-10-11, see `.kiro/specs/daemon-api/`; implemented and deployed as
v0.3.1, validated GO 2026-10-11): the local API
on `/run/snitch/api.sock` (`-api`), JSON lines documented in `examples/api.md` (every local user
reads status, rules, programs, learned, a windowed connection table, and subscribes to events,
2 s summaries and state lines; root and the user in `/etc/snitch/operator` run the trial verbs and
edit the overlay `/etc/snitch/rules.d/local.toml`, merged over the rules file), event dedupe,
per-socket byte counting by socket cookie; `scripts/api-check.sh` is its check.
Spec `dns-tap` (2026-10-12, see `.kiro/specs/dns-tap/`; implemented, release pending as
v0.4.0): the plain UDP DNS tap, host-wide address-to-name cache and allow rules by name,
compiled live; names on events, table entries and learned observations, tap counters in status.
Spec `kde-tray` (2026-11-23, see `.kiro/specs/kde-tray/`): the user-side `snitch` binary —
`snitch tray`, the KDE tray for Plasma 6 (one StatusNotifierItem with six drawn state icons,
the facts menu, notifications with Allow and Block; only the operator answers, and every
answer is one `rule.add` into the overlay — nothing changes a mode from the tray), the
tray's autostart and launcher entries (`desktop/snitch-tray.desktop`, shipped twice), the
godbus dependency above, released as
`snitch-linux-amd64` with its sha256. Open there: the host check on chandali and the final
caps/CI task. Since desktop-split (2026-11-29) the two desktop entries are the KDE package
`snitch-kde`'s, and the base package `snitch` ships none; the packages are
`snitch_<version>_amd64.deb`, `snitch-kde_<version>_all.deb` and, with increment 4,
`snitch-hyprland_<version>_all.deb` beside the two binaries.
Spec `c-hardening` (2026-11-25, see `.kiro/specs/c-hardening/` and `docs/c-hardening.md`;
implemented, root gates pending): extended clang warnings with `-Werror`, the four deferred
cppcheck findings fixed, layout and limit contracts, counted fail-open runtime contracts in
both programs served as `counters` in the API status, exact-size record decoders, six fuzz
targets, a 58-frame hostile DNS corpus, and the pinned bindings check in CI.
Spec `tui` (2026-11-27, see `.kiro/specs/tui/` and `docs/tui.md`): Bubble Tea v2 + Lip Gloss
v2 terminal UI (`overview` default, `egress`), `snitch status` JSON, `snitch default
deny|allow [--keep]`, and `snitch-check`/`scripts/tui-check.sh`, retiring the legacy client
and its units/assets.
Spec `lsm-activation` (2026-11-27, see `.kiro/specs/lsm-activation/`): `internal/lsm` (stdlib +
`internal/contract`) probes whether `bpf` is active in `/sys/kernel/security/lsm`, whether
the kernel supports BPF LSM, and whether GRUB already configures it; `api.Status.Hook`,
daemon log/status/trial refusal, TUI tag + bottom line, `snitch status` `down` class, 7th
tray state `Blind` (`kernel hook inactive`), and deb GRUB drop-in + `lsm-cmdline` +
`postinst`/`postrm` (running `update-grub` on configure and removal; amended 2026-11-28: autostart enable, restart on
upgrade, `prerm` stop + disable on remove).
The active `desktop-split` spec includes ownership, process traces, tunnel
reporting, `snitch watch` and `snitch ask`. The latter offers block, temporary
block on a compatible daemon, and later. Consult `.kiro/handover.md` for the
remaining host checks and `docs/hyprland.md` for session setup.

Remaining work

1. Keep terminal allow answers gated on `write-gate`. Track program identity
   on subvolumes in `.kiro/steering/roadmap.md`. Location and charts follow
   the terminal release as a separate milestone.
2. Velociraptor (server in the k3s cluster at 10.0.0.63) enrichment: it supplies the
   CrowdStrike-style graph (process tree -> socket -> destination) behind a verdict. OpenObserve
   (http://10.0.0.54:40002, org default; OTLP gateway in k3s :4317/:4318) gets one batch per
   host every 10 min and shows that graph as a (limited) Sankey: process -> destination -> verdict.
   Then fleet rules as files (base + per host), Nix flake (buildGoModule), releases.
