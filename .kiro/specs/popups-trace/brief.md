# Brief: popups-trace

## Problem

A question about a connection ("may `node` talk to 203.0.113.7:443?") cannot be answered from
the executable alone: the operator needs to know which process tree started it. The Python
client reads `/proc` after the fact, so short-lived programs such as `curl` have exited by then
and the popup can only say so. On hosts without a notification server with actions (the
Hyprland VM), there is no question at all once the Python client is gone.

## Current State

- Events carry `pid`, `ppid`, `comm`, `path`; `examples/api.md` notes that `viaExecutable` has
  no counterpart and that "the process trace comes with the popups spec".
- `kde-tray` (upstream) owns the API client, the question policy (which events ask, dedupe,
  answer to `rule.add`) and the KDE notification front end.
- The Python client's `snitch watch` (user service) and `snitch ask FILE` define the popup
  flow: one popup at a time, `o` allow, `x` block, `O` / `X` temporary, `esc` later, keys
  ignored for the first 0.6 s, the trace below the destination.

## Operator Decision (2026-11-28)

KDE is not the only environment: many Hyprland systems run without KDE, without a
StatusNotifierItem host and without a notification server that has actions. The question
flow is therefore remade **terminal-driven and desktop-agnostic**: the terminal popup is the
primary front end on every desktop, the KDE tray an optional extra. It comes with **key
bindings** in two places: inside the popup (the keys below) and in the compositor, so the
operator can summon the pending question or the TUI from any desktop (documented `bind` /
`exec` lines for Hyprland and Sway, a global shortcut for Plasma). Headless hosts install no
desktop part at all: the deb is split into `snitch` (daemon, `snitch` CLI and TUI, units,
GRUB setup) and a desktop package (tray autostart, the watcher's autostart / user unit,
desktop entries), so the GUI parts are optional.

## Desired Outcome

Every event that can lead to a question carries a process trace captured in the kernel at the
moment of the decision (the chain of ancestors with their executables), so it is complete even
when the process has exited. `snitch watch` (a user service, started by the desktop package on
any session) asks in a terminal popup on every desktop, Hyprland without KDE included, with
the same keys as the Python client; a compositor key binding brings up the pending question or
the TUI. The tray's notification, where a KDE-style host exists, shows the same trace. The
answer is an overlay rule, as in `kde-tray`.

## Approach

Capture the ancestor chain in the BPF program on the paths that already report an event
(bounded walk over `real_parent`, executable identity per level), carry it on the event and the
API's `event` line as an optional field, and render it in both front ends. The terminal popup
is a small bubbletea program started like the Python one (`terminal = ...` in the config,
e.g. `foot`, `kitty`, `alacritty`, `konsole`), placed by the compositor (a floating window
rule documented for Hyprland and Sway). `snitch ask` without a file answers the oldest
pending question, so one compositor binding (`bind = SUPER, N, exec, <terminal> -e snitch
ask`) reaches it; `snitch` opens the TUI the same way.

## Scope

- **In**: the kernel-side trace and its Go decoding; the optional `trace` field in the API and
  `examples/api.md`; `snitch watch`, `snitch ask` (terminal-driven, desktop-agnostic, the
  primary question front end); popup key bindings and documented compositor bindings
  (Hyprland, Sway, Plasma); temporary rules (`O` / `X`) and snooze if the overlay can express
  them; the trace in the tray's notification; the desktop package's watcher autostart / user
  unit.
- **Out**: the overview and the egress graph (`tui`); Velociraptor enrichment (the fleet
  process graph); any decision based on the trace (it informs the operator, it is not a key).

## Boundary Candidates

- BPF: the bounded ancestor walk and the event layout.
- Daemon: decode, the wire field, the document.
- Client: trace rendering shared by notification and popup; the popup program; the watcher.

## Out of Boundary

- The deb split itself (headless `snitch` + optional desktop package) lands first, on its
  own, so headless hosts are supported before the popups exist; this spec only adds the
  watcher to the desktop package.

- The question policy and the API client: reused from `kde-tray`, not forked.
- The verdict logic of the decision hook: the trace must not add a path that can deny.

## Upstream / Downstream

- **Upstream**: `kde-tray` (client, question policy), `daemon-api` (event shape).
- **Downstream**: `tui` (shows the trace in its detail view), Velociraptor enrichment.

## Existing Spec Touchpoints

- **Extends**: `daemon-api` (one optional field on `event`; `scripts/api-check.sh` gains it).
- **Adjacent**: `dns-tap` (its design pinned the decision hook as unchanged against v0.3.1;
  this spec is the one that changes it, and says so).

## Constraints

- Fail-safes: the walk is bounded and cannot fail closed; a verifier-rejected program means the
  daemon does not attach, which is allow. Enforce-mode tests are trap-protected trials.
- The event must stay within the ring buffer's budget; the trace is captured only where an
  event is reported anyway.
- Regenerated bindings are committed; CI never runs clang.
