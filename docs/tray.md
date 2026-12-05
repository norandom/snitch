# `snitch tray`: the KDE tray

`snitch tray`, run as an ordinary user with no privileges, puts snitch into the KDE system
tray: one item whose icon tells the daemon's state at a glance, a menu with the daemon's
facts, and questions with Allow and Block. It talks to the daemon's
[API](daemon.md#api) — everything it shows comes from `/run/snitch/api.sock` — and the only
thing it ever writes is the rule an operator clicked, through the daemon's `rule.add`.

By hand:

```sh
snitch tray
```

`usage: snitch tray [-api PATH] [-ask all|enforce] [-operator-file PATH]`, the defaults
being `-api /run/snitch/api.sock`, `-ask all` and `-operator-file /etc/snitch/operator`
(the file that decides who may answer). The exit codes:

| exit | when |
|---|---|
| `0` | Quit in the menu, or SIGINT/SIGTERM: the item is removed, the name released, still-open notifications closed first |
| `1` | no desktop session (no session bus), the session bus lost, or a tray is already running (the message names its pid) |
| `2` | a usage error |
| `70` | a bug in the tray's own wiring (a contract violation; the kernel notices nothing) |

## States

The icon alone tells whether anything is enforced or wrong; when more than one
condition holds, the first that holds in this order wins: daemon not running,
kernel hook inactive, kill switch set, rules error, enforce kept, enforce trial, monitor.
The first four also mark the item as needing attention, so the desktop does not hide them among the inactive
ones. The icon set is drawn by the program, not loaded from a theme: the seven states differ
in shape and every stroke carries a light halo, so they read on a light and on a dark panel.
The images here are the 44 px ones; this directory holds both sizes (the 22 px pair is the
panel's).

| | state | the icon says |
|---|---|---|
| ![tray icon: daemon not running](tray-gone-44.png) | **daemon not running** | dashed outline with a cross: snitchd's API is unreachable — not started, gone, or 10 s silent (the tooltip then says "not answering"). The tray retries on its own |
| ![tray icon: kernel hook inactive](tray-blind-44.png) | **kernel hook inactive** | extended red horizontal bar across the shield's middle (extending past the outline on both sides): `bpf` is not in the kernel's active LSM list, so connections are neither seen nor blocked |
| ![tray icon: kill switch set](tray-kill-44.png) | **kill switch set** | red slash: the kernel allows everything until the switch is cleared |
| ![tray icon: rules error](tray-rules-error-44.png) | **rules error** | amber exclamation mark: the daemon's last rules load failed; the menu shows its error text in full |
| ![tray icon: enforce kept](tray-kept-44.png) | **enforce kept** | green shield: enforcement stays on, also across reboots, until it is unkept |
| ![tray icon: enforce trial](tray-trial-44.png) | **enforce trial** | shield half filled: a timed trial runs; the tooltip carries its deadline in local time and the minutes left |
| ![tray icon: monitor](tray-monitor-44.png) | **monitor** | plain outline: deny by rule only; connections no rule covers are allowed and reported |

The tooltip names the state in words — and every other condition that holds too — plus
`learning` while the daemon learns and `questions paused` while questions are paused.
Entering `kernel hook inactive` posts one urgent notification (`snitch: kernel hook inactive`)
with the daemon's sanitised reason (or `Connections are neither seen nor blocked.` if blank);
it fires once on entry and never repeats while the state holds.

## Menu

One click on the item opens the facts of `snitchd status`, with the state as the
first row (`snitch: monitor` — or whatever holds): the Mode, the Trial (its deadline and
time left, or `no trial`), Enforce kept, the Kill switch, Learning, Loaded (programs and
rules), the Rules file, the Overlay file, the DNS tap (on with its names and compiled
counts, or off with the daemon's reason), and snitchd's version and start time. The Role row
says whether this user may answer questions. When `kernel hook inactive` holds, the first row
is `snitch: kernel hook inactive`, any recorded mode, trial or kept enforce stays listed in
its row, and an additional row names the cause: `Kernel hook: reboot pending`,
`Kernel hook: boot not configured`, or `Kernel hook: kernel lacks BPF LSM`. Fact rows are
information, never clickable — while the daemon is gone the menu says so and lists nothing
stale. The only actions are `Pause questions` (a ticked row that pauses and resumes questions
for the running tray; while paused the tray asks nothing, keeps nothing waiting) and `Quit`.

## Questions

When a connection that no rule covers is blocked (enforce) or allowed
because the daemon monitors, a notification asks: the program, its executable path, the
destination name when the daemon knows one, the address, the port, the protocol — and
whether it was blocked or allowed, not yet decided on. When the daemon could follow the
processes that started the connection, a `Started by:` line names them after the program's
lines, nearest first — each by its configured name, else by its executable's path, else by
`pid N` when nobody could name it (`Started by: npm › /usr/bin/bash › /usr/bin/konsole`) — and
a chain the kernel stopped at its fixed depth ends in `… cut`. The overview's detail pane renders
a trace the same way on its `trace` line, from the row's most recent entry rather than from the
event, and shortens it to the terminal's width when the line is too long; the note does not
shorten it ([docs/tui.md](tui.md)). Nothing is asked for a connection a
rule decided, the local network, one allowed by the kill switch or a stale heartbeat, or
anything that connected before the tray started; `-ask enforce` leaves only the denied ones
in. One question is open at a time, up to 32 wait (the 33rd drops the oldest; the open one
says how many wait and were dropped), a question nobody answers closes after 60 s, and the
same program (or path, for an unknown program), destination, port and protocol is not asked
about again for 10 min. When the daemon reports that the rules changed (an answer here or in
another front end, or a reload), the open question closes and the waiting ones are dropped,
none of them held for those 10 min and none writing a rule: a connection the new rules leave
undecided asks again with the daemon's next event about it. After an Allow or Block, no
question opens until the daemon reports a rules change, the rule is not added, the daemon is
lost, or about 5 s have passed, so the answer's own report does not close the question after it. Because a question about a program outside the rules file is keyed by
its path, a process that makes its path read like that of another program outside the rules
file (by mounting its own binary over that program's path in a private mount namespace) raises
a question that looks like that program's, and once it is answered, closed or left to time out,
that program's question with the same destination, port and protocol is not asked for those 10
min; the answer writes a rule for the path, which the daemon resolves to the file at that path
in its own mount namespace, so a Block then applies to the real program (a deny rule applies in
monitor mode too). Closing a question or
clicking its body writes nothing; only Allow and Block do, both as one ordinary overlay
rule (the overlay `/etc/snitch/rules.d/local.toml`, see the [API](daemon.md#api)) through
the daemon's `rule.add` — the tray never edits a file itself:

| answer | the rule written |
|---|---|
| Allow, destination known by name | allow that program to that name (its subdomains included) for the connection's protocol and port |
| Allow, no name | allow that program to that single address, for the connection's protocol and port |
| Block | deny that program to that single address — by address even when a name is known (the API refuses a deny by name), and a deny rule applies in monitor mode too |

Every rule carries the note `snitch tray` and the time; the daemon answers with its outcome
sentence (`rule added: …`), shown as a notification that closes on its own. A refusal or 10 s
of silence writes nothing — "rule not added", and the same connection may ask again at once.
Allow and Block appear only for root and the user named in `/etc/snitch/operator`; with no
buttons the question says so (`No answer here: only the operator can decide`), and a program
that cannot be identified says that instead. For the button guess the operator file must be
world-readable (0644, as the deployment creates it): a file the tray cannot read shows the
tray as a reader (one line on stderr explains), while the daemon keeps the last word on the
write.

A tunnel daemon's encrypted traffic to its peer, which the daemon labels tunnel transport
([docs/daemon.md](daemon.md#tunnels)), asks nothing when the daemon allowed it because it
monitors; the application's own connection through the tunnel asks as any connection does.
Transport that was blocked because no rule allows it (a trial or kept enforce) still asks, with
`-ask all` and `-ask enforce` alike. The cost: the label comes from the daemon's
classification, and its [documented limits](daemon.md#limits) ("Labels that can mislead")
include ways a local program can get its connections labelled tunnel transport. Those
connections then raise no question in monitor mode, though the terminal UI still lists and
marks them ([docs/tui.md](tui.md#tunnel-traffic)). The program's other connections ask as
usual: its DNS and STUN, and its TCP unless the tunnel list marks the program `tcp`, are
labelled ordinary. In enforce mode a connection blocked because no rule allows it still asks.

## Autostart

The `snitch-kde` package ships `snitch-tray.desktop` twice: in `/etc/xdg/autostart/`, so
Plasma and every other XDG session start `snitch tray` at login for every user, and in
`/usr/share/applications/` as a launcher for the menu. The base package `snitch` ships
neither, so no entry of the tray is installed on a host that has only the base (the `snitch
tray` command itself is in the base, as `/usr/bin/snitch`): until
`snitch-kde` is added, the tray is started by hand or by a user's own entry (below). Since
desktop-split, 2026-11-29. Before it the one deb shipped the launcher entry (up to 1.2.0);
its autostart entry as a conffile existed only in a commit that was never released.

Both entries are regular files, not conffiles, and the package runs no maintainer script. That
is what makes the package behave as it does:

- **Install**: the first login after the install starts the tray; to start it now, run
  `snitch tray &`.
- **Remove** (`apt remove snitch-kde`): both entries leave with the package, so new sessions
  start no tray, while `snitch` and the daemon keep running unchanged.
- **Install again**: the autostart entry and the launcher are back, byte for byte.
- **Upgrade**: an edit of the system entry `/etc/xdg/autostart/snitch-tray.desktop` is
  replaced by the package's file. A system-wide change therefore does not belong in that
  file: put it in a site autostart directory that overrides the system entry, the way a
  user's own directory does (next).
- **Your own account**: a user's entry in `~/.config/autostart` overrides the system entry
  for that user alone, and no package touches it: installing, upgrading and removing
  `snitch-kde` leave it the same file, so the choice survives upgrades. To turn autostart off
  for your user only, shadow the system entry:

  ```sh
  printf '[Desktop Entry]\nHidden=true\n' > ~/.config/autostart/snitch-tray.desktop
  ```

Without any package (in a checkout the entry is `desktop/snitch-tray.desktop`), copy it for
your user:

```sh
cp desktop/snitch-tray.desktop ~/.config/autostart/
```

The entry runs `snitch tray` at KDE's earliest autostart phase (safe: the item appears
within 10 s of the tray host, whatever order Plasma starts in), and needs `snitch` on PATH:
the `snitch` package installs it as `/usr/bin/snitch`, or from the release assets install
`snitch-linux-amd64` as `snitch`:

```sh
install -m 755 snitch-linux-amd64 ~/.local/bin/snitch
```

Started by the session it behaves exactly as when started by hand (a second start still
exits 1).

### Hyprland and Waybar

Hyprland runs no XDG autostart entries by itself (a session started through `uwsm` does,
through systemd's XDG autostart generator). Start the tray from `hyprland.conf`:

```ini
exec-once = snitch tray
```

A package for Hyprland, `snitch-hyprland`, follows in a later release and is not in this one;
the line above is how the tray starts today.

The icon shows in any StatusNotifierItem host; on Hyprland that is Waybar's `tray` module.
The `snitch status` line is a second, independent indicator for the bar (see
[docs/tui.md](tui.md#status-bar-example-waybar)):

```json
"modules-right": ["custom/snitch", "tray"],
"tray": { "spacing": 8 },
"custom/snitch": { "exec": "/usr/bin/snitch status", "return-type": "json", "interval": 5 }
```

Notifications with Allow and Block need a notification daemon that supports actions (mako,
dunst, swaync); without one the tray still shows its icon and menu.

## What it cannot do

No mode ever changes from the tray: no menu entry and no verb starts,
keeps, unkeeps or ends a trial, sets or clears the kill switch, or changes the mode in any
other way — the operator decided against tray verbs; enforcement stays with `snitchd`. The
tray enforces nothing: the kernel decides with or without it, and hung, crashed or absent,
every verdict stays what it was. It writes only on the click: nothing but Allow and Block
reaches the daemon's `rule.add`, it edits no rule file, removes no rule, replaces no rule.
And a reader's tray cannot decide: without the operator role it shows and notifies but
answers nothing.

## Regenerating the icon images

The PNGs in this directory are written by the icon test into the directory
`SNITCH_TRAY_ICONS` names. From the repo root (the path must be absolute: `go test` runs in
the package's directory):

```sh
SNITCH_TRAY_ICONS=$PWD/docs go test ./internal/sni -run TestPixmapsPNGHelper
```
