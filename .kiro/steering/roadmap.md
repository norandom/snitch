# Roadmap

## Overview

snitch is Little-Snitch-style egress control for Linux: `snitchd` decides in the kernel, and the
user-side `snitch` binary shows and asks. The daemon side is shipped through v0.4.0 (rule
loading, persistent trial, deploy service, daemon API, DNS tap), and `cmd/snitch/` now ships
both `snitch tray` and the Bubble Tea TUI (`overview`, `egress`, `status`, `default`, `-version`);
the legacy Python client has retired. Alert popups (`watch`, `ask`) and process tracing return
with `popups-trace`.

This phase builds the user side in shippable specs, all clients of the API in `examples/api.md`,
none of them touching BPF outside `popups-trace`. It started with the KDE tray (`kde-tray`)
and the Bubble Tea TUI (`tui`); hardening write authorisation (`write-gate`) precedes alert
popups (`popups-trace`). Since 2026-11-29 `desktop-split` (`.kiro/specs/desktop-split/`) is the
spec that carries `popups-trace`, `unknown-bucket`, `vpn-double-count` and `geoip-charts`
forward, in six increments, and `headless-deb` is what it delivered with its first; the items
below say which.

## Approach Decision

- **Chosen**: one Go user binary, `snitch`, with verbs (`tray`, `egress`, `status`, `default`,
  `-version`, TUI overview as default; later `watch` and `ask` in `popups-trace`). The tray speaks D-Bus directly through `github.com/godbus/dbus/v5`:
  `org.kde.StatusNotifierItem` with a `com.canonical.dbusmenu` menu, and
  `org.freedesktop.Notifications` for the notifications. The API client and the
  "answer becomes a rule" logic live in `internal/` packages so the popups and the TUI reuse them.
- **Why**: pure Go, one new dependency (BSD-2-Clause, no cgo), so the static build and the
  release workflow stay as they are. Speaking StatusNotifierItem directly gives the `Status`
  property (`NeedsAttention` for kill switch and daemon gone) and a tooltip, and it is
  testable against a private session bus. The icons turned out differently from what this
  line first promised: the tray draws its own pixmaps for all seven states, not theme names —
  every state differs in shape and every stroke carries a light halo, so they read on Breeze
  light and dark alike (`kde-tray` research.md, Decision: icons).
- **Rejected alternatives**:
  - `fyne.io/systray`: less code of ours, but icons only as pixmap bytes, no `Status`, a
    process-global API that fights the jobs and delegates rules of `tech.md`, and godbus would
    still be needed for the notifications.
  - A Plasma applet (QML) or a Qt/Python tray: a second language and a runtime dependency on
    the desktop host, against the "Go for both binaries" decision.

## Scope

- **In**: the KDE tray (status icon, status menu, notifications with Allow and Block), the
  Bubble Tea TUI (`overview`, `egress`, `status`, `default`), `write-gate` write-authorisation
  hardening, and alert popups with a kernel-side process trace (`popups-trace`).
- **Out**: trial verbs in the tray menu (the operator decided against them on 2026-11-23; they
  stay on `snitchd trial | keep | unkeep | end` and, later, the TUI); a remote transport for
  the API (the tray talks to the daemon on its own host); inbound traffic (fail-safe 1); any
  change to the decision hook for the tray.

## Constraints

- Fail-safes (`fail-safes.md`) are design constraints. No user-side client may switch the mode
  on its own; a client that dies or hangs changes nothing in the kernel.
- `tech.md` code shape is binding: caps, delegates over interfaces, jobs, contracts.
- Everything user-facing is built against `examples/api.md`, not against the Go types.
- Clients must run as an ordinary user. Writes (`rule.add`) need the operator role
  (`/etc/snitch/operator`); a reader's tray shows and notifies but cannot answer.
- A deny by name is refused by the API: Block is always by address.

## Boundary Strategy

- **Why this split**: the tray shipped first with no kernel change and no terminal, proving the
  client package (`kde-tray`). The Bubble Tea TUI (`tui`) shipped next on that shared client,
  retiring the legacy Python client. `write-gate` tightens daemon write authorisation before
  `popups-trace` adds kernel-side process tracing and the `watch`/`ask` terminal popups.
- **Shared seams to watch**:
  - The API client package (connect, reconnect, subscribe, resync after `dropped`): owned by
    `kde-tray`, reused unchanged by the other two.
  - "Which event deserves a question" and "an answer becomes an overlay rule": owned by
    `kde-tray` as a pure package; `popups-trace` adds the trace and the terminal front end and
    must not fork the logic.
  - Notifications against popups: on KDE the notification is the question; the terminal popup
    is for hosts without a notification server with actions. One host runs one of them.

## Direct Implementation Candidates

- [ ] dns-tap bookkeeping -- tasks 1.4, 2.5, 3.3, 3.4 and the three parents are unchecked and
  `spec.json` says `tasks-approved`, although the commits record them as done and v0.4.0 is
  released. Run `/kiro-validate-impl dns-tap`, then tick the boxes and set the phase.
- [x] snitchd on chandali (done 2026-11-28, see `lsm-activation` 7.2 notes) -- only with the operator's go (`lsm-activation` task 7.2): install
  the built `.deb` package (which checks `CONFIG_BPF_LSM=y`, writes
  `/etc/default/grub.d/snitch-lsm.cfg` for
  `lsm=lockdown,capability,landlock,yama,apparmor,ima,evm,bpf`, and runs `update-grub`),
  enable the units and create `/etc/snitch/operator`, run `scripts/lsm-check.sh` before reboot
  to verify the inactive/reboot-pending warnings on every surface, then reboot and re-run
  `scripts/lsm-check.sh` to confirm the hook is active and the overview shows programs with
  destinations (monitor mode only). Kernel 7.3 is newer than the 7.2 the bindings were
  generated on; CO-RE should carry it, the bounded monitor run proves it.

## Specs (dependency order)

- [x] kde-tray -- `snitch tray`: StatusNotifierItem icon and status menu, KDE notifications with Allow and Block for undecided or denied connections; creates `cmd/snitch` and the API client package. Dependencies: none
- [ ] write-gate -- mandatory (see `.kiro/specs/tui/requirements.md`, Mandatory Follow-up): the daemon authorises writes by uid alone, so any program of the operator's account can send them itself; loosening writes (allow rule, deny removal) and `trial` / `keep` must need more than the uid, tightening writes and the way back stay easy. Before popups-trace is implemented. No brief yet. Dependencies: daemon-api
- [x] headless-deb -- delivered by `desktop-split` (increment 1, tasks 1.1-1.8, release 1.3.0): the deb is split into `snitch` (snitchd, the `snitch` CLI/TUI binary, units, GRUB setup; no Depends, Recommends bpftool only, so with recommends it pulls in no session bus, desktop or graphical library) and the optional `snitch-kde` (the tray's autostart entry in `/etc/xdg/autostart` as a regular file and the launcher entry; Depends snitch (= version); Recommends a D-Bus session bus; Suggests Plasma; no maintainer script). The release ships both debs (eight assets), smoke groups 11-13 and lintian per package file cover both, and the README has the headless install. The name `snitch-desktop` is superseded; a third package, `snitch-hyprland`, is built from increment 4 on. Operator decision 2026-11-28; it also supersedes the unpushed local v1.2.1 (autostart in the single deb). Dependencies: lsm-activation
- [ ] popups-trace -- superseded by `desktop-split` (increments 2-4: the identity of every connection, the process trace, the terminal question with `watch`/`ask` and the Hyprland package); the final cross-check is its task 7.1. The item as written: kernel-side process trace on events; `snitch watch` and `snitch ask` remade terminal-driven and desktop-agnostic as the primary question front end (Hyprland without KDE first-class), popup keys and compositor key bindings (Hyprland, Sway, Plasma), the watcher in `snitch-desktop` (the package is `snitch-hyprland` now); the trace in the tray's notifications (KDE an optional extra). Operator decision 2026-11-28, see the brief. Dependencies: kde-tray, write-gate, headless-deb
- [ ] unknown-bucket -- superseded by `desktop-split` (increment 2: the socket-owner iterator and the path on every event); the final cross-check is its task 7.1. The item as written: no connection without a program: today the kernel writes the exe path (`bpf_d_path`) only for programs outside the rules file or with the flag, and the daemon's `/proc/<pid>/exe` fallback misses processes that already exited, so their events land in the table's `unknown` bucket. Carry the exe inode + device on every event and the path once per program (cached by inode), so every row names its program. Overlaps popups-trace's kernel-side trace. No brief of its own. Dependencies: none
- [ ] vpn-double-count -- superseded by `desktop-split` (increment 5: the tunnel classification); the final cross-check is its task 7.1. The item as written: traffic through Tailscale, WireGuard, OpenVPN and similar is counted twice: the application's connection to the tunnel address (Tailscale 100.64/10, fd7a:115c:a1e0::/48) and the VPN daemon's encrypted UDP to the peer (on chandali `tailscaled` sendmsg to 159.69.58.118:36057, 52115 allows in one hour). Classify the tunnel daemon's flows as transport (by program, and its tunnel interface/addresses), count them apart from the applications' own traffic, and keep them out of application totals and questions. No brief of its own. Dependencies: none
- [ ] geoip-charts -- superseded by `desktop-split` (increment 6: the location lookup and the three views); the final cross-check is its task 7.1. The item as written: country and ASN per destination from a local database only (never a network lookup; licence check: DB-IP Lite is CC BY 4.0, MaxMind GeoLite2 needs an account), on table entries, events, TUI and tray. New TUI views beside the existing bar charts: a terminal world map with marks where traffic goes (weighted by bytes or connections); a bandwidth line chart, global or for the application selected in the list (navigable per application); a chart of protocols by port (443/tcp, 53/udp, 22/tcp, ..., well-known names). Data: the daemon's per-socket-cookie byte counters and 2 s summaries. No brief of its own. Dependencies: vpn-double-count (so tunnel traffic is not charted twice)
- [ ] identity-subvolume -- SECURITY, found in review on 2026-12-06, not fixed: the kernel program identifies an executable by its filesystem's superblock device and inode number (`bpf/snitch.bpf.c`, the `programs` lookup; the daemon resolves the rules file the same way, `internal/rules/identity.go`). All subvolumes of one btrfs filesystem share that device and each numbers its inodes anew, and an unprivileged user may create a subvolume in a directory they can write to; so on a host whose configured executables are on btrfs, a local user can create files until one has a configured program's inode number, put their own binary in it and run it: the kernel maps the process to that program, with its allow rules (a way round default deny in enforce; trusted-looking, unasked traffic in monitor). The same holds for an overlayfs over several filesystems without `xino`, and in principle for a reused inode number. Verified in the project's code and in the kernel source (subvolume creation unrestricted, per-subvolume inode counters); NOT run end to end, no btrfs host was at hand. Hosts on ext4 or xfs are not affected by the btrfs case. Check a host: `findmnt -t btrfs -o TARGET,SOURCE,FSROOT`, and the filesystem type of each path the rules file names. Candidate fixes: add the subvolume to the identity (kernel side through CO-RE, `STATX_SUBVOL` on Linux 6.10+ in the daemon; kernel C, regenerated bindings, a root check); meanwhile warn in `snitchd check` and the status when a resolved executable is on btrfs or such an overlay. The full statement is in `.kiro/specs/desktop-split/tasks.md`, last notes. Interim measure delivered 2026-12-05: `snitchd check`, the log and the status warn when a configured executable is on such a filesystem (`docs/daemon.md`, "Program identity"); the weakness itself stays open. Dependencies: none
- [x] tui -- the Bubble Tea TUI (`overview`, `egress`, `status`, `default`), rule edits, trial verbs, and retirement of the legacy frontend. Dependencies: kde-tray

## Later phases (no briefs yet)

In the order of `CLAUDE.md`: Velociraptor enrichment (process tree, socket, destination behind
a verdict), OpenObserve batches (one per host every 10 min, the Sankey), fleet rules as files
(base + per host), the Nix flake.

---
_created 2026-11-23 by discovery: "continue with this project and also add KDE tray support"_
_updated 2026-11-29 (desktop-split): headless-deb delivered as `snitch` + `snitch-kde`; popups-trace, unknown-bucket, vpn-double-count and geoip-charts point to desktop-split_
