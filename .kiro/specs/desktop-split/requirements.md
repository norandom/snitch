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

## Introduction

snitch v1.2.0 ships as one package that mixes the backend with a KDE-only desktop part, asks
its questions only through KDE notifications, shows an `unknown` row for programs it could
not name, counts tunnelled traffic twice, and knows nothing about where a destination is.
This feature makes the desktop optional and plural, and makes the picture complete: three
packages (headless backend with the terminal client, KDE front end, Hyprland front end), a
terminal-driven question that works on any desktop, a named program and its process trace on
every connection, tunnel transport counted apart, and location with three new terminal views.

Decisions taken where the operator's go-ahead left a recommendation standing (2026-11-28;
change them in review if wrong): `write-gate` stays its own spec and a prerequisite for
allow answers in the question popup; the kernel-side process trace of the former `popups-trace` item is part of
this spec; the GeoIP database is installed by the operator, not shipped or downloaded by a
package.

## Boundary Context

- **In scope**: the three packages, their contents, relations, install, upgrade and removal
  behaviour, and their release, smoke and package-checker coverage; the terminal question
  (`snitch watch`, `snitch ask`), its keys, temporary answers and compositor bindings; the
  program identity and process trace on every event; tunnel transport classification in
  counting and display; destination country and network from a local database; the world
  map, bandwidth chart and protocol chart in the terminal UI; documentation (README headless
  section, per-desktop pages, a guide for building other front ends on the backend); tests
  without root and the host checks.
- **Out of scope**: authorising writes by more than the user id (`write-gate`, a separate
  spec that the question popup waits for); any verdict based on location, trace or tunnel
  class (they inform, they are never a rule key here); packages for desktops other than KDE
  Plasma and Hyprland (they use the base package's terminal client, and the documented
  generic entries); package formats other than deb; editing a user's compositor or bar
  configuration; downloading or bundling a GeoIP database; Velociraptor and OpenObserve.
- **Adjacent expectations**: the fail-safes (`.kiro/steering/fail-safes.md`) hold unchanged:
  egress only, local network always allowed, heartbeat and kill switch fail open, enforce only
  as a trial; nothing here adds a path that can deny. The API (daemon-api) gains optional
  facts only: older clients keep working against the new daemon, newer clients treat an
  older daemon's missing facts as "not reported". The tray (kde-tray) keeps its behaviour and
  moves its session integration into its own package. The maintainer-script promise of
  `lsm-activation` 7.10 (boot setting, enable at boot, restart on upgrade, stop on removal)
  stays with the base package. This spec supersedes the roadmap items `headless-deb`,
  `popups-trace`, `unknown-bucket`, `vpn-double-count` and `geoip-charts`, and the unreleased
  single-package tray autostart (commit `ff492b0`).

## Requirements

### Requirement 1: The headless base package
**Objective:** As an operator of a server without a desktop, I want one package with the
daemon and the terminal client and nothing of a desktop, so that I can install and run
snitch headless.

#### Acceptance Criteria
1. The `snitch` package shall contain the daemon, the `snitch` command with its terminal UI
   and one-shot verbs, the system services, the boot setting and the sample rules, and no
   desktop entry, autostart entry or other session file.
2. The `snitch` package shall declare no dependencies and shall recommend only the tool for
   the kill switch from a root console.
3. When the `snitch` package is installed with recommended packages on a host without a
   desktop, the package manager shall pull in no session bus, no desktop environment and no
   graphical library.
4. When only the `snitch` package is installed, the snitch terminal UI, `snitch status`,
   `snitch default` and the daemon's own verbs shall work as they do today.
5. The `snitch` package shall keep the install, upgrade and removal behaviour stated in
   `lsm-activation` requirement 7 (boot setting, services enabled at boot on a fresh install,
   a running daemon restarted on upgrade, stopped and disabled on removal).
6. When a host with `snitch` 1.2.0 upgrades to the split `snitch` package, the upgrade shall
   succeed without any other package, keep the rules and operator files, and leave the
   daemon running the new version.

### Requirement 2: The KDE Plasma package
**Objective:** As a Plasma user, I want the tray to be there after I install one package, so
that I do not copy files by hand.

#### Acceptance Criteria
1. The `snitch-kde` package shall depend on the `snitch` package of the same version and
   shall recommend a session bus.
2. When `snitch-kde` is installed, the next Plasma session of any user shall start the tray
   without further steps.
3. The `snitch-kde` package shall provide a launcher entry for the tray.
4. Where a user has disabled the tray's autostart for their own account, upgrades of
   `snitch-kde` shall keep that choice.
5. When `snitch-kde` is removed, new sessions shall no longer start the tray, and the
   `snitch` package and the daemon shall keep running unchanged.
6. The `snitch-kde` package shall run no maintainer action that starts, stops or enables a
   system service or changes a mode.

### Requirement 3: The Hyprland package
**Objective:** As a Hyprland user without KDE, I want a front end that needs neither a
system tray nor a notification server with buttons, so that I am asked about connections
and can see the state in my bar.

#### Acceptance Criteria
1. The `snitch-hyprland` package shall depend on the `snitch` package of the same version
   and shall not depend on, recommend or suggest any KDE package.
2. When `snitch-hyprland` is installed and the user has enabled the watcher once as
   documented, every later Hyprland session of that user shall run the watcher.
3. The `snitch-hyprland` package shall ship ready-to-include configuration examples for the
   compositor (starting the watcher, key bindings for the pending question and for the
   terminal UI, a floating-window rule for the question) and for the status bar (the state
   module and the tray module), and shall not modify any user's configuration.
4. Where the session's status bar hosts a system tray, the tray started as documented shall
   show its icon and menu there as on Plasma.
5. If no notification server with actions and no system tray host exist, then the question
   and the state indicator shall still work through the terminal question and the bar module.
6. The `snitch-kde` and `snitch-hyprland` packages shall be installable together, and
   answering a question in one front end shall close it in the other.

### Requirement 4: The terminal-driven question
**Objective:** As an operator on any desktop, I want a connection nobody has decided on to
ask me in a terminal window with one-key answers, so that I can decide without KDE.

#### Acceptance Criteria
1. While the watcher runs, when an event arrives that the existing question policy turns
   into a question, the watcher shall open one question in the user's configured terminal,
   showing the program, the destination with its name when known, the protocol and port, the
   verdict so far, and the process trace.
2. The watcher shall show one question at a time and shall queue the others in arrival
   order, asking once per program and destination while that question is open or snoozed.
3. When the operator presses `o`, the question shall write an allow rule for that program
   and destination; when the operator presses `x`, it shall write a block rule; each as one
   overlay rule through the daemon, exactly as the tray's Allow and Block do.
4. When the operator presses `O` or `X`, the question shall write the same rule as a
   temporary one that stops applying after the configured period (default 15 minutes)
   without any further action, including across a daemon restart.
5. When the operator presses `esc`, the question shall close without writing a rule and
   shall not ask again for that program and destination for the configured snooze period
   (default 10 minutes).
6. The question shall ignore key presses during the first 0.6 seconds after it appears.
7. When `snitch ask` is run without arguments, it shall show the oldest pending question in
   the current terminal, or say that nothing is pending and exit successfully.
8. If the user is not the operator, then the question shall show the same facts without the
   answer keys and shall say who may answer.
9. If the daemon refuses or fails a write, then the question shall show the daemon's reason
   and keep the question pending.
10. If the configured terminal cannot be started, then the watcher shall keep the question
    pending for `snitch ask`, report the failure once in its log, and keep running.
11. If the daemon is unreachable, then the watcher shall keep running, ask nothing, and
    resume when the daemon is back.
12. The watcher and the question shall never change a mode, start or end a trial, or touch
    the kill switch.
13. The question shall not be released as a way to write allow rules before `write-gate` is
    in effect; until then a build may ship it answering with block and later only.

### Requirement 5: Every connection names its program
**Objective:** As an operator, I want every connection attributed to an executable, so that
no traffic hides in an `unknown` row.

#### Acceptance Criteria
1. When the kernel reports a decision, the event shall carry the identity of the deciding
   program's executable, whether or not the program is in the rules file and whether or not
   the process still exists when the daemon handles the event.
2. The overview, the egress graph, the tray, the question, the learned observations and the
   API shall show a program's configured name when it has one and its executable path
   otherwise.
3. If the kernel could not determine the executable for an event, then the daemon shall
   count that event in a served counter and the clients shall show the row as
   `unidentified` with its process name.
4. While the host runs a workload of short-lived programs (processes that exit within
   milliseconds of connecting), the overview shall show no row labelled `unknown`.
5. The additional identity shall not change any verdict, and shall not cause events to be
   lost at a rate above the one measured before this feature under the same load.

### Requirement 6: The process trace
**Objective:** As an operator answering a question, I want to see which process tree started
the connection, so that I can tell a build tool's `curl` from one I did not start.

#### Acceptance Criteria
1. When an event can lead to a question, the event shall carry the chain of ancestor
   processes with their executables, captured at the moment of the decision, up to a fixed
   documented depth.
2. When the connecting process has already exited, the trace shown shall still be complete
   up to that depth.
3. If the chain is longer than the fixed depth, then the trace shall say that it was cut.
4. The question, the tray's notification, the terminal UI's detail view and the API's event
   line shall show the same trace.
5. The trace shall inform only: no rule and no verdict shall depend on it.
6. If the trace cannot be captured for an event, then the decision shall be made as without
   it and the event shall be delivered without a trace.

### Requirement 7: Tunnel transport is counted apart
**Objective:** As an operator using Tailscale, WireGuard or OpenVPN, I want my traffic
counted once, so that totals and charts are true.

#### Acceptance Criteria
1. When a program recognised as a tunnel daemon sends its encapsulated traffic to a tunnel
   peer, the daemon shall mark those connections as tunnel transport in the table, the
   events and the API.
2. The totals, the bar charts, the bandwidth chart, the protocol chart and the world map
   shall exclude tunnel transport by default, and shall offer one documented key to include
   it.
3. The overview shall still list tunnel transport, marked as such, with its own byte and
   connection counts.
4. When an application connects to an address inside a tunnel, the clients shall show that
   connection under the application and mark it as going through the tunnel.
5. The daemon shall recognise Tailscale, WireGuard and OpenVPN without configuration, and
   shall let the operator name further tunnel programs in configuration.
6. The watcher and the tray shall ask no question about a tunnel daemon's transport to a
   peer that the same daemon has already been allowed to reach.
7. The tunnel classification shall change no verdict: a rule applies to tunnel transport
   exactly as to any other connection.
8. If a recognised tunnel program also opens ordinary connections (its control plane, DNS,
   updates), then those shall be counted as ordinary connections of that program.

### Requirement 8: Destination country and network
**Objective:** As an operator, I want to see where a destination is and whose network it is
in, so that an unexpected country or provider stands out.

#### Acceptance Criteria
1. Where a location database is installed at the documented path, the daemon shall attach
   the country and the network operator (name and number) to table entries, events and
   learned observations for public destination addresses.
2. The daemon and the clients shall never contact a network service to locate an address.
3. If no database is installed, or it cannot be read, then every function outside location
   shall work unchanged, the status shall say that location is unavailable and why, and the
   location views shall say so instead of showing an empty map.
4. The daemon shall attach no location to local-network addresses and shall label addresses
   inside a tunnel as such.
5. When the database file is replaced, the daemon shall use the new one without a restart
   and shall report its date in the status.
6. The status shall report the database's licence attribution when the database requires
   one, and the documentation shall name at least one freely licensed database and how to
   install and update it.
7. The overview and the question shall show the country and network next to the destination.

### Requirement 9: The world map
**Objective:** As an operator, I want a map with marks where my traffic goes, so that I see
the geography at a glance.

#### Acceptance Criteria
1. When the operator opens the map view, the terminal UI shall draw a world map sized to
   the terminal with one mark per destination location in the selected time window.
2. The terminal UI shall scale each mark by the selected measure, bytes or connections, and
   shall distinguish allowed from denied traffic.
3. When the operator moves the selection to a mark, the terminal UI shall list the
   programs, destinations and amounts behind it.
4. While a program is selected in the list, the map shall show only that program's
   destinations, and one key shall return to all programs.
5. The map shall list destinations without a known location in a separate count.
6. If the terminal is smaller than the minimum the map needs, then the terminal UI shall
   show a per-country table instead.
7. The map shall remain readable without colour and in terminals without extended
   characters.

### Requirement 10: The bandwidth and protocol charts
**Objective:** As an operator, I want throughput over time and the protocol mix, so that I
see when and how a program talks, beside how much.

#### Acceptance Criteria
1. When the operator opens the bandwidth view, the terminal UI shall draw a line chart of
   bytes sent per second over the selected time window for all programs.
   Received bytes are deferred under the operator decision of 2026-11-28
   recorded in tasks 6.14–6.16. Do not plot unavailable data as zero.
2. When the operator selects a program in the list, the bandwidth chart shall show that
   program alone, and the operator shall be able to step to the next and previous program
   without leaving the chart.
3. While the bandwidth view is open, the chart shall advance with the daemon's summaries,
   without a restart of the view.
4. When the operator opens the protocol view, the terminal UI shall chart traffic by
   protocol and destination port for the selected window, by bytes or by connections,
   naming well-known ports and grouping the remainder as `other`.
5. While a program is selected, the protocol chart shall show that program alone.
6. The existing bar charts and their keys shall remain as they are, and each new view shall
   be reachable by one documented key and listed in the help.
7. If the daemon offers no history for the selected window (it started later), then the
   charts shall show the available part and say from when it starts.

### Requirement 11: Release, checks and documentation
**Objective:** As the maintainer, I want every package built, checked and documented like
the one before, so that a release cannot ship an untested package.

#### Acceptance Criteria
1. When a release is tagged, the release shall publish the three packages and the two
   static binaries, each with its sha256, all at the same version.
2. The package smoke test shall, on both supported distributions, install `snitch` alone
   and prove that no desktop file is present, then install each front-end package and prove
   its files, its dependency on the same version, and its removal leaving `snitch` intact.
3. The package checker shall pass for each package at the committed threshold on both
   supported distributions.
4. The package builds shall stay reproducible: the same commit shall give the same bytes.
5. The README shall describe the headless install, which package to add for KDE Plasma and
   for Hyprland, and that other desktops use the terminal client; the per-desktop
   documentation shall cover the watcher, the question keys and the compositor bindings.
6. The tests that need no root shall cover the question's keys and timing, the pending
   queue, the trace rendering, the tunnel classification, the location lookup with and
   without a database, and the three views at the minimum and a large terminal size.
7. The kernel-side changes shall pass the existing root checks on the dev VM in monitor
   mode before a release, and a host check on chandali (Plasma) and on a Hyprland host
   without KDE shall be run by the operator and recorded.
8. The API document shall describe every new optional fact with an example.

### Requirement 12: The backend is open to other front ends
**Objective:** As someone on a desktop this project ships no package for (GNOME, for
example), I want a documented way to build my own tray or question front end on the
backend, so that I do not depend on the KDE or Hyprland package.

#### Acceptance Criteria
1. The documentation shall contain a front-end guide under `docs/` that describes how a
   third-party front end connects to the backend, reads the state, subscribes to events,
   decides which events are questions, answers one with a rule, and finds out who the
   operator is.
2. The front-end guide shall contain a complete minimal example that shows the state and
   answers one question using nothing but the `snitch` package.
3. The front-end guide shall state what a front end must never do (change a mode, start or
   end a trial, touch the kill switch without the operator's explicit action) and that the
   daemon, not the front end, has the last word on every write.
4. The `snitch-kde` and `snitch-hyprland` front ends shall use only what the front-end guide
   documents, so that a third-party front end can do everything they do.
5. When the API gains or changes a fact a front end depends on, the release notes and the
   front-end guide shall say so, and existing documented facts shall keep their meaning
   within a major version.
6. The README shall point users of other desktops to the terminal client and to the
   front-end guide.
