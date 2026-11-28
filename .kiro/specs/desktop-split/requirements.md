# Requirements Document

## Project Description (Input)

**Who has the problem.** The operator of a Linux host running snitch: on a headless server
(no desktop at all), on a KDE Plasma desktop, and on a Hyprland desktop without KDE (many
Hyprland systems have no StatusNotifierItem host and no notification server with actions).

**Current situation (v1.2.0).** One deb, `snitch`, ships the daemon, the `snitch` CLI/TUI
binary, the units, the GRUB/LSM setup and the tray's desktop entry; `apt` pulls a D-Bus
session bus as a Recommends, and the tray is not started by any session unless the user
copies a file (the unpushed commit `ff492b0` put the autostart into the single deb and is
superseded by this spec). The only question front end is the KDE tray's notification; on
Hyprland without KDE nobody is asked. In the overview, connections of programs the daemon
cannot name land in an `unknown` bucket (the kernel sends the exe path only for programs
outside the rules file, and the `/proc/<pid>/exe` fallback misses exited processes). Traffic
through Tailscale, WireGuard, OpenVPN and similar is counted twice (the application's flow to
the tunnel address and the tunnel daemon's encrypted transport to the peer). Destinations
have no location, and the TUI has bar charts only.

**What should change.** One overarching spec, operator decisions of 2026-11-28
(`.kiro/steering/roadmap.md`: `headless-deb`, `popups-trace`, `unknown-bucket`,
`vpn-double-count`, `geoip-charts`; `.kiro/specs/popups-trace/brief.md`):

(A) Packaging split into separate debs:
- `snitch` — the headless backend + CLI: snitchd, the `snitch` CLI/TUI binary, systemd
  units, GRUB/LSM setup; no desktop files; Recommends bpftool only; installs and runs on a
  server with no desktop.
- `snitch-kde` — the KDE Plasma tray: StatusNotifierItem tray autostart in
  `/etc/xdg/autostart`, launcher entry; Depends `snitch (= version)`.
- `snitch-hyprland` — the Hyprland front end without KDE: terminal-driven question popups
  (`snitch watch` / `snitch ask`, popup keys `o` / `x` / `O` / `X` / `esc`), compositor key
  bindings, the Waybar `snitch status` module and tray-module documentation, user-unit or
  `exec-once` autostart; Depends `snitch (= version)`.
- The release ships every deb with its sha256; smoke and lintian cover each; the README
  gets a headless install section.

(B) The to-do features:
- `unknown-bucket`: the program's executable identity comes from the kernel on every event,
  so no connection lands in `unknown`.
- `vpn-double-count`: the tunnel daemon's transport is counted apart from the applications'
  own traffic.
- `geoip-charts`: country and ASN per destination from a local database only (never a
  network lookup); TUI world map with marks where traffic goes, a bandwidth line chart
  (global, or for the application selected in the list), and a protocols-by-port chart,
  beside the existing bar charts.

**Constraints.** The fail-safes in `CLAUDE.md` are design constraints, not options.
`write-gate` stays a mandatory predecessor of any popup that writes a loosening rule.

## Requirements
<!-- Will be generated in /kiro-spec-requirements phase -->
