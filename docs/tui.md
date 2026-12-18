# `snitch` Terminal UI and User CLI

`snitch` is the unprivileged user binary for `snitchd`. It talks only to the daemon's Unix socket (`/run/snitch/api.sock` by default) and never touches BPF maps or kernel state directly. Hanging, killing, or crashing `snitch` leaves the daemon's mode, rules, trial deadline, and kernel verdicts unchanged.

## Verbs and Flags

```
usage: snitch [egress | status | default | tray | api | ask | watch] | snitch -version
```

| Invocation | Behaviour |
|---|---|
| `snitch [-api PATH] [--since WINDOW]` | Default verb: opens the interactive connection overview (`program › host › address`). Requires `stdin` and `stdout` to be terminals. |
| `snitch egress [-api PATH] [--since WINDOW]` | Opens the interactive TUI directly on the egress graph view. Requires `stdin` and `stdout` to be terminals. |
| `snitch status [-api PATH]` | Queries the daemon once (800 ms timeout), ignores `config.toml`, prints one Waybar JSON line to `stdout`, and exits `0`. |
| `snitch default deny\|allow [--keep] [-api PATH]` | Starts an enforce trial (`deny`, duration from `trial` in `config.toml`), keeps enforce across deadlines and reboots (`deny --keep`), or returns to monitor mode and clears any trial/kept state (`allow`). Uses a 5 s per-RPC timeout; if the daemon asks a `[y/N]` question, requires a terminal, flushes typeahead, waits 0.6 s, and continues only on `y`. |
| `snitch tray [-api PATH] [-ask all\|enforce] [-operator-file PATH]` | Starts the StatusNotifierItem desktop tray client (defaults: `-ask all`, `-operator-file /etc/snitch/operator`). |
| `snitch api [-api PATH] [-follow] [LINE...]` | Sends each `LINE` to the daemon verbatim and in order (one JSON request per line; with no `LINE`, the non-blank lines of `stdin`, one request each) and prints every line the daemon sends, verbatim, one per line, as it arrives. Exits `0` once every request has its `reply` or `error` (an `error` is printed like any other line: the daemon, not this verb, decides); with `-follow` stays connected after that and keeps printing pushed lines until `SIGINT`/`SIGTERM` (exit `0`). Exits `1` when the daemon is unreachable, does not answer within 5 s, or closes the connection first, when the verb is interrupted before every request has its answer, or when the socket is not owned by `uid 0` (refused before anything is written). The daemon authorises every line as the calling user. |
| `snitch ask [-api PATH] [-key KEY]` | Shows the oldest uncovered question from the last 15 minutes, or the one selected by the watcher. With nothing pending it prints a notice and waits for a key in an interactive terminal. |
| `snitch watch [-api PATH] [-terminal COMMAND [ARG...]]` | Watches live events and opens one question at a time. Only one watcher can run per user. |
| `snitch -version` / `snitch --version` | Prints the build version (`dev` for an unlinked build) and exits `0`. |

Common flags:

- `-api PATH` / `--api PATH` (also `-api=PATH` / `--api=PATH` for overview, `egress`, `status`, `default`, `api`): daemon Unix socket path (default `/run/snitch/api.sock`).
- `--since WINDOW` / `-since WINDOW` (overview and `egress`): starting time window; must be one of `15m`, `30m`, `1h`, `24h`, `7d`.

## Keys

### Overview and Shared Keys

| Key | Where | Action |
|---|---|---|
| `up`, `down`, `pgup`, `pgdown`, `home`, `end` | overview, graph | Overview: move cursor by one row, one page, or to first/last row. Graph: scroll its source and destination lines by one line, one page, or to the first/last line (only when they do not fit the terminal; the line under them then reads `lines A-B of N`) |
| `enter`, `right`, `l` | overview | Open a closed row one level |
| `left`, `h` | overview | Close an open row, or move to its parent row |
| `x`, `space` | overview | Block or unblock the selected program, host, `IP Addresses` group, or address via overlay rules (protected programs require a second `x` or `space` after the warning; any other key disarms) |
| `s` | overview | Sort by activity, cycling through the `resort` intervals |
| `S` | overview | Sort by name (case-insensitive) |
| `/` | overview | Open incremental search (`enter` applies, `backspace` deletes one rune, `esc` clears and closes) |
| `esc` | overview | Clear an active search filter or close search |
| `t` | overview, graph | Cycle to the next time window in `periods` |
| `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9` | overview, graph | Jump to the 1st–9th time window in `periods` |
| `e` | overview, graph | Toggle between overview and egress graph |
| `v` | overview, graph | Count tunnel transport in the egress graph's totals, or leave it out again (left out at start); the notice line says which ([Tunnel Traffic](#tunnel-traffic)) |
| `T` | overview, graph | Start an enforce trial for the configured `trial` duration (opens `[y/N]` confirmation) |
| `K` | overview, graph | Keep enforce mode beyond the trial deadline and across reboots (opens `[y/N]` confirmation) |
| `E` | overview, graph | End enforce/trial and return to monitor mode immediately (no confirmation) |
| `U` | overview, graph | Unkeep enforce mode immediately (no confirmation) |
| `y` | confirmation | Confirm an open `[y/N]` prompt after the 0.6 s gate; any other non-repeat key cancels |
| `q`, `ctrl+c` | overview, graph | Quit and restore the terminal (`q` also quits when the terminal is below `80x20`) |

### Action-Key Guards

Before any write or mode-change key (`x`, `space`, `T`, `K`, `E`, `U`, `y`) is accepted:

1. Key repeat (`Repeat`) is ignored so a held key cannot toggle rules.
2. Keys arriving within 50 ms of the previous key are ignored (burst guard for terminals without bracketed paste).
3. While a confirmation prompt is open, all keys are ignored for the first 0.6 s.
4. If the daemon socket does not belong to `uid 0` (`FOREIGN (not root)`), writes are refused locally.
5. If the daemon is unreachable, writes are refused locally.

Bracketed pastes are routed only as sanitised text into an open search line and never trigger action keys.

## Program Names, `unidentified` and Origin Marks

The overview, the egress graph and the log pane name every program by one rule: its configured name from the rules file when it has one (`curl`), otherwise its executable's path (`/usr/bin/dig`). The daemon's wire name `unknown`, which stands for a program outside the rules file, is shown nowhere.

| What the daemon reports for a row | What `snitch` shows |
|---|---|
| a configured name | the name |
| no name, an executable path | the path |
| neither, because the kernel could not read the executable | `unidentified`, followed by the process name in parentheses when the row carries one: `unidentified (curl)` |
| bytes nobody claimed (`origin: "unresolved"`) | one row titled `unidentified`, which cannot be opened or blocked and is not a source of the egress graph |

A program whose rows all lack a path is one program row, named after the process name of its most recent row; all rows without a path, whichever process made them, share that one program row and one source line of the egress graph, and the detail pane of one of their address rows names that row's own process name. The detail pane's `program` line shows the program's name and its executable's path (`-` when none is known); for a program outside the rules file the name is the executable's base name (`tool  /home/user/bin/tool`), so the path is printed once and the marks after the line stay visible at 80 columns. Search matches what is shown, so `/` finds a path, `unidentified`, a process name or an origin mark. A denied connection is logged by the same rule: `denied unidentified (curl) > 9.9.9.9:443`.

Bytes the daemon booked without seeing a connect event belong to a row without a destination: it looked the socket's owner up instead. In the overview such a row is listed under its program's `IP Addresses` group, titled with its origin instead of an address. In the egress graph it is a source line of its own, with the mark after the program's name and no destination lines, and it counts as its program in the heading. The detail pane of such a row explains its mark in place of the `remote` line (`origin    inbound: bytes of a connection a peer opened to this program`). A program's `inbound` and `earlier` rows are two rows.

| `origin` | Mark | The bytes were sent on |
|---|---|---|
| `inbound` | `[inbound]` | a connection a peer opened (this host sends the replies) |
| `earlier` | `[earlier]` | a socket that existed before the daemon started |

`x` or space on such a row, or on an `IP Addresses` group holding only such rows, says `no rule can name it` and writes nothing: there is no address to rule on. `x` on the program's own row rules on its connections as for any program; under such a program-wide deny the program row and its address rows show `[x]`, while the `IP Addresses` group holding such rows and the `[inbound]`/`[earlier]` rows themselves show `[ ]`, because a rule has no destination to match for a row without one. An older daemon sends neither `origin` nor `comm`; its rows are named by the same rule.

Two executables outside the rules file that report the same path are two programs to the daemon when their identities differ: it keeps their rows apart by the executable's identity (`exe` in the [API reference](../examples/api.md#event)), so the events of one do not change the other's tunnel mark, counts or bytes. Two files can share an identity (two btrfs subvolumes, some overlayfs mounts, an inode number reused after a deletion; [docs/daemon.md](daemon.md#limits)), and then their rows are one, as before. Two rows appear after a package upgrade (the old file's rows beside the new file's until they age out), with two containers, and with a process that put its own binary at another program's path. `snitch` lists both under the one program row of that path; where two of its address rows (or two `[inbound]` or `[earlier]` rows) would read the same, each title ends in ` #1`, ` #2` and so on. The number only tells the rows apart: it follows the string order of the identities, which says nothing of which file is the older or the genuine one (a process can pick a filesystem whose identity sorts first), and a number stays on its row while the same rows are listed. It comes last in the title, where a title shortened in the middle keeps it; the detail pane's `path` line ends in it too, but a `path` line wider than the terminal loses its end, the number with it. The detail pane names a numbered row's identity (`exe 0:44:77`) at the end of its `remote` line, else of its `traffic` line, whichever first has room for it whole, else on the pane's seventh line when that line is free; no line is cut or moved for it, so when none has room the pane does not show it; a snapshot's rows carry it, and `snitch api '{"type":"snapshot","id":1,"window":"1h"}'` prints them. A rule written from either row (`x`) names the path, and the daemon applies it to the executable it finds at that path in its own view of the file system, which need not be the one the row is about. A row whose title no other row shares has no number and no `exe` in its pane, and an older daemon sends no `exe`: its rows look as before.

The daemon reports which processes started a connection when it could follow them (`trace` in the [API reference](../examples/api.md)). The detail pane of a row whose most recent entry carries that trace shows it on a `trace` line: the processes that started the connection, nearest first, each by its configured name, else by its executable's path, else by `pid N` when nobody could name it (`trace     npm › /usr/bin/bash › /usr/bin/konsole`). The pane keeps its seven lines and its `mode` line; the trace goes on the seventh line. With no rule or one rule for the program that line is blank, so nothing else moves (`rule      (none)` stays). With two rules or more it held the second rule: the first rule line then ends in ` (+N more)`, N being the rules it no longer shows, as the second rule line already does from the third rule on. When that line is too long for the terminal, the rule's text is shortened in the middle so that the count stays on screen. A chain the kernel stopped at its fixed depth ends in `… cut`; a chain too long for the line shows its nearest steps and ends in `› …`, or in `› … cut` when the kernel also stopped it. A chain of one step too long for the line is shortened in the middle (at 80 columns `/home/user/.local/shar…ak/app/org.example.Tool/x86_64/stable/bin/tool`; when the kernel stopped the chain the name is shortened further and followed by ` … cut`) and ends in neither `› …` nor `› … cut`. A row whose most recent entry carries no trace keeps its `mode` and `rule` lines. The tray's question renders a trace the same way and does not shorten it: the pane fits its line, the note does not. The note shows the trace of the event it asks about, the pane the trace of the row's most recent entry, so the two can differ when the row has seen a newer event ([docs/tray.md](tray.md#questions)).

## Tunnel Traffic

Traffic through Tailscale, WireGuard or OpenVPN leaves the host twice: as the application's connection to an address inside the tunnel, and as the tunnel daemon's encrypted packets to its peer. The daemon labels both ([docs/daemon.md](daemon.md#tunnels)). An older daemon labels nothing: `snitch` then shows no mark and no tunnel line, and `v` changes nothing on screen but the notice line, which says that the window holds no tunnel transport.

In the overview a mark never shortens what a row or the detail pane showed without it. A textual mark follows the title only when the whole title and the whole mark fit the column; otherwise an address row carries a one-letter marker in the slot where a row with children has its arrow, and a program, host or `IP Addresses` row carries no mark. At 80 columns an address row has room for `[transport]` only when its title is at most 12 cells, so the marker is the usual form there.

| Mark | Row | Means |
|---|---|---|
| `[transport]` | program, host, `IP Addresses` group, address | the row is, or holds, a tunnel daemon's transport to its peer: its bytes include that transport |
| `T` before the title | address | the same, where `[transport]` does not fit |
| `[via tailscale0]`, else `[inner]` | address | the connection's route leads into the named tunnel interface (`[inner]` when the name does not fit or the daemon sent none) |
| `I` before the title | address | the same, where neither fits |

The detail pane of a marked address row names the class at the end of the `remote` line (`tunnel transport`, `inner via tailscale0`), else of the `traffic` line, whichever first has room for it whole; else on the pane's last line (`tunnel    inner via tailscale0`) when that line is free, which it is with no trace and fewer than two rules for the program; else at the end of the `mode` line when it fits there (`mode      monitor  tunnel inner via tailscale0`). No pane line is shortened for it; when none of them has room the pane does not name it. An interface name longer than 15 cells, the kernel's limit, is cut. Search does not match the marks.

The overview lists every row with its own bytes whichever way `v` is set. The egress graph counts tunnelled traffic once, as the application's: at start it leaves transport out of its heading's total and program count, its sources, bars and rates and the choice of the ten largest sources. Its third line then says how much it left out and from which programs (`tunnel transport left out: 44K from tailscaled   v: include`), or how many programs when their names do not fit; a program named there that sends nothing else is missing from the heading's count, which is one reason that count can be lower than the header's. After `v` the graph counts transport: each program's transport is a source of its own, marked `[transport]` after the program's name when both fit the source column, else `[T]` after the name shortened to make room, with its peers as destinations, and the heading's total grows by the amount the third line names. A program that sends only transport is a source of the graph only then; its row stays in the overview either way. Inner connections count under their application in both states. The third line is blank while the window holds no transport bytes, and while byte counting is off.

The labels follow the daemon's view and can mislead: a socket bound to the physical interface is labelled inner while its packets leave in clear, and a process that reports a carrier's path can share the carrier's row and its label ([the limits](daemon.md#limits)).

## Kernel Hook Warning

When the daemon reports that the BPF LSM kernel hook is not active, both the overview and the egress graph warn without blocking navigation, time windows, graph toggling, or quitting:

- **Header tag (`inactive`)**: inserts `NO KERNEL HOOK` directly after `snitch |` in the error style so it stays visible within the `80x20` minimum terminal size regardless of mode or kept enforce.
- **Bottom line**: whenever no confirmation prompt, search bar, or transient notice occupies the bottom line, `snitch` renders one fixed message:

| Daemon `hook` state | Bottom line |
|---|---|
| `inactive`, `pending: true` | `kernel hook inactive: connections not seen or blocked - reboot to activate` |
| `inactive`, `pending: false` | `kernel hook inactive: connections not seen or blocked - boot not configured` |
| `inactive`, `unsupported: true` | `kernel hook unavailable: kernel built without BPF LSM - snitch cannot work` |
| `unknown` | `kernel hook could not be checked` |

When the daemon later reports `active` (for example after a reboot and daemon restart), the header tag and bottom line are removed automatically without restarting `snitch`. Older daemons that omit `hook` show no hook warning.

## Configuration

`snitch` reads `~/.config/snitch/config.toml` for the overview, `egress`, and `default` verbs (`status` ignores it). When the file does not exist, built-in defaults apply.

| Key | Default | Description |
|---|---|---|
| `periods` | `["15m", "30m", "1h", "24h", "7d"]` | Non-empty ordered subset of the five daemon windows (`15m`, `30m`, `1h`, `24h`, `7d`) cycled by `t` and `1`–`9`. |
| `since` | `"1h"` | Starting time window; one of `15m`, `30m`, `1h`, `24h`, `7d` (overridden by `--since`). |
| `protect` | `["hypr-rdp", "sshd"]` | Programs requiring two `x` / `space` presses to block. Entries in `config.toml` only add to this floor; `hypr-rdp` and `sshd` stay protected. |
| `resort` | `[10, 20]` | Activity re-sort intervals in whole positive seconds, cycled by `s`. |
| `trial` | `"10m"` | Duration for `T` and `snitch default deny`; bounded to `1m`..`1h`. |

## Terminal questions

`watch` starts `ask` with an argument list. Set `terminal = ["foot", "--app-id=snitch-ask", "-e"]`
or supply the command after `-terminal`. There is no default terminal. A missing or
unusable terminal leaves manual `snitch ask` available. The [Hyprland guide](hyprland.md)
covers the bindings, watcher and Waybar.

After 600 ms, the operator can press `x` to block, `X` to block temporarily on
daemon 1.4.0 or later, or Escape to defer. Readers see the facts and can dismiss
the question. The daemon currently leaves the allow keys disabled.
`temporary` defaults to `15m` and `snooze` to `10m`. Both accept whole seconds
from `1m` through `24h`. The watcher uses `snooze` after dismissal. A manual
invocation selects from the daemon snapshot independently of that timer.
`charset` accepts `auto` or `ascii`. A malformed duration or character set
affects only the verb that uses it. A command-line terminal takes precedence
over a malformed configured terminal. `session` and unknown keys are ignored.


## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Clean quit (`q` / `ctrl+c`), `SIGINT`/`SIGTERM`, `-version`, `status` (always exits `0`), or successful `default`. |
| `1` | `stdin` or `stdout` is not a terminal (`snitch` / `snitch egress`); `prctl(PR_SET_DUMPABLE, 0)` hardening failed; daemon refusal/error, declined prompt, or non-terminal confirmation in `default`; session-bus failure in `tray`. |
| `2` | Usage error (unknown verb or flag, missing flag value, extra arguments to `-version`) or invalid configuration (`--since` / `periods` / `since` naming an unserved window, `trial` outside `1m..1h`, empty `periods` or `resort`, unparseable `config.toml`). |
| `ask` | Exit `0` for answered or nothing pending, `3` for later, `1` for an unavailable daemon or terminal, and `2` for bad arguments or configuration. |
| `70` | Internal contract violation. The terminal is restored before the stack trace is printed to `stderr`; kernel decisions are unaffected. |
| `api` | In one line: `0` once every request has its `reply` or `error` (an `error` is the daemon's answer, printed like any other line), or, with `-follow`, when `SIGINT`/`SIGTERM` ends the stream; `1` when the daemon is unreachable, does not answer within 5 s, or closes the connection first (in the request phase or during a follow), when the socket is not owned by `uid 0` (refused before anything is written), or when a signal interrupts before every request has its answer; `2` for a usage error (unknown flag, a line containing a newline, no request line at all, a `stdin` line over the limit). |

## Status Bar Example (Waybar)

Invoke `snitch status` by its absolute path in Waybar's custom module configuration:

```json
"custom/snitch": {
  "exec": "/usr/bin/snitch status",
  "return-type": "json",
  "interval": 5
}
```

`snitch status` outputs a single JSON object with `text`, `class`, and `tooltip`:

- `class`: `"allow"` in monitor mode, `"deny"` in enforce mode, or `"down"` if the daemon cannot be reached within 800 ms, the kernel hook is inactive, the kill switch is set, or the socket is not owned by `uid 0`. (`active`, `unknown`, and omitted `hook` keep `allow`/`deny`; `snitch status` still prints one line and exits `0`.)
- `text`: shield icon (solid `\U000F0498` for `deny`, outline `\U000F0499` for `allow`/`down`), followed by the count of connections denied in the last hour when greater than zero.
- `tooltip`: sanitised multi-line summary: when the kernel hook is inactive, the first line is the daemon's sanitised `hook.reason` (falling back to `kernel hook inactive: connections are neither seen nor blocked` if blank), followed by any kill-switch line, mode/trial deadline, denied count, and any rules error.

## Limits

- **Log file vs. daemon journal**: `~/.local/state/snitch/snitch.log` (opened with `0700`/`0600` permissions, `O_NOFOLLOW`, and owner checks) is a local convenience for the TUI's log pane. The `snitchd` systemd journal is the authoritative audit record for every rule change and mode transition.
- **Client protections do not hold on X11 or against direct socket writes**: The TUI's defences against another program of the same user (0.6 s confirmation gate, paste isolation, 50 ms burst guard, repeat guard, terminal output sanitisation, `PR_SET_DUMPABLE = 0` anti-attach hardening, and `SO_PEERCRED` root check) do not hold in an X11 session, where other X11 clients can observe and inject input. They also cannot stop another program running under the operator's account from connecting to `/run/snitch/api.sock` directly and sending `rule.add`, `rule.remove`, `trial`, or `keep`, because the daemon currently authorises writes by peer UID alone (closing that gap is the planned `write-gate` follow-up).
- **The block marker is a prediction**: The `[x]` / `[ ]` marker is calculated locally from the rules and program metadata the daemon reports, following the kernel's lookup order. Port-range rules are reported by the daemon with port `0` and therefore appear wider in the marker than they are, and rules matched by DNS name stop matching a row if the daemon no longer attaches that name to the connection entry. The `verdict` column shows what the kernel actually did.
- **Use absolute paths in autostart and status bars**: Both desktop autostart entries (`Exec=/usr/bin/snitch tray`) and status bar modules (`"exec": "/usr/bin/snitch status"`) should call the binary by its absolute path (such as `/usr/bin/snitch`) so a modified `PATH` cannot shadow it.
