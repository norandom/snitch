# The snitchd API

`snitchd` listens on a unix socket, `/run/snitch/api.sock`, and speaks JSON lines: one object
per line in both directions. Any local user reads; root and the operator write. The bubbletea
TUI, the popups and the tray are built against this document, not against the Go code; the
source of truth for the shapes is `internal/api/types.go`, and `scripts/api-check.sh` proves
the document against a running daemon.

Every example below is one line on the wire. Long ones are shown wrapped for reading; the
daemon never wraps and never pretty-prints.

## Connecting

* Socket: `/run/snitch/api.sock`, mode 0666 in a 0755 directory (the unit's
  `RuntimeDirectoryMode=0755`; the status file next to it stays 0600). `-api <path>` moves it,
  `-api ""` turns the API off; the daemon runs without it when the socket cannot be created
  (one `api off:` line in the journal, the kernel side is unaffected). The socket's directory
  is set to 0755, so it must be a directory of its own: a shared one (sticky or
  world-writable, like `/tmp`) is refused with `api off:` and left unchanged.
* This VM's `nc` is netcat-traditional and has no `-U`, so the check script and these notes use
  python3. The snippet sends one request line (argument 1) and prints every line the daemon
  sends for N seconds (argument 2): a `status` round trip, or a subscription you watch.

```sh
python3 - '{"type":"status","id":1}' 1 <<'PY'
import socket, sys, time
req, secs = sys.argv[1], float(sys.argv[2])
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect("/run/snitch/api.sock")
s.sendall(req.encode() + b"\n")
s.settimeout(0.2)
end, buf = time.monotonic() + secs, b""
while time.monotonic() < end:
    try:
        chunk = s.recv(65536)
    except socket.timeout:
        continue
    if not chunk:
        break
    buf += chunk
    while b"\n" in buf:
        line, buf = buf.split(b"\n", 1)
        print(line.decode())
PY
```

A subscription for ten seconds: `python3 - '{"type":"subscribe","id":1}' 10 <<'PY' ... PY`
with the same body; run `curl https://9.9.9.9/` from another shell meanwhile and the event
shows up. On a host with `socat` the same thing is one line:

```sh
printf '%s\n' '{"type":"status","id":1}' | socat -t 1 - UNIX-CONNECT:/run/snitch/api.sock
printf '%s\n' '{"type":"subscribe","id":1}' | socat -t 10 - UNIX-CONNECT:/run/snitch/api.sock
```

## Envelope

Every line is one JSON object with a `type`. A request carries an `id` greater than 0; the
daemon answers every request line with exactly one `reply` or `error` carrying the same `id`.
Unsolicited lines (`event`, `summary`, `state`, `dropped`) carry `id: 0`. An `error` for a line
that was not JSON carries `id: 0` too, because there was no id to echo.

```json
{"type": "status", "id": 1}
```

```json
{"type": "reply", "id": 1, "ok": true}
```

```json
{"type": "error", "id": 1, "error": "unknown type: stats"}
```

A reply's payload fields depend on the request type (below); `ok` is always true on a reply.
Empty lists are omitted (`rules`, `programs`, `learned`, `entries`): a missing list means none.
Times are RFC 3339 in UTC (`2026-10-11T12:00:01Z`; an event's `time` may carry a fractional
second of up to nine digits, absent at whole seconds, so parse it with an RFC 3339 parser,
not a fixed format); an
unset time is `""`. The `cookie` of an event is a 64-bit unsigned integer and can exceed 2^53:
parse it as an integer, not a double.

Errors every request can get:

| `error` | when |
|---|---|
| `bad json: ...` (`id` 0) | the line did not parse |
| `line longer than 65536 bytes (65536 allowed)` (`id` 0) | the line was over the limit; the rest of it is discarded and the connection stays open |
| `missing field: type` | no `type` |
| `unknown type: <t>` | a type not in the list below |
| `missing field: <name>` | a required field of that type is absent (named in the request sections) |
| `<type>: write requires the operator` | a write from a reader (see Authorization) |
| `<type>: not available` | the daemon has no backend for the verb (a daemon started without the part the verb needs) |
| `too many clients` (`id` 0, then the connection is closed) | the 65th client |

## Authorization

The role is decided once per connection from the peer's credentials (`SO_PEERCRED`):

* **reader**: every local user. `status`, `rules`, `programs`, `learned`, `snapshot`,
  `subscribe`, `unsubscribe`.
* **writer**: uid 0, and the one user named in `/etc/snitch/operator`. Everything a reader
  has, plus `trial`, `keep`, `unkeep`, `end`, `rule.add`, `rule.remove`.

A write from a reader is refused with `<type>: write requires the operator`, for example
`trial: write requires the operator`; nothing is changed, and the refusal is journaled with the
uid like an accepted write.

`/etc/snitch/operator` holds one user name on its first line (the VM repo deploys it with the
desktop user). The daemon reads it when it starts and again when the file changes, with the
same two-second stamp as the rules file. Like a sudoers file, it must be a regular file owned
by root and not writable by group or others (0644 is right); otherwise it is ignored with one
journal line, `operator file /etc/snitch/operator ignored: mode 0664 is writable by group or
others`, and root alone writes. No file means the same. A connection keeps the role it was
given; reconnect after the file changes.

Every write, accepted or refused by its backend, leaves one journal line with the caller's uid,
the request and the outcome: `api: trial by uid 1000 {"type":"trial","id":8,"duration":"10m"}
-> ok: enforce until ...` or `-> error: ...`. A write a reader attempted is journaled too:
`api: rule.add by uid 1000 refused: write requires the operator`.

## Requests

The thirteen request types. Each shows one request and one reply.

### status

The daemon's facts, from memory (nothing waits on a file). `source` is `files` for a daemon
that follows the trial and kept files under `/var/lib/snitch` (the service) and `flag` for one
started with `-mode`, which then reports `trial: ""` and `kept: false` whatever the files say.
`trial` is the deadline of the running trial or `""`. `rulesError` is `""` or the last failed
reload as `<time>: <error>` (the error alone when the overlay was already invalid at startup).
`counting` says whether the byte counter attached. `clients`, `dropped`, `entries` and
`evictions` are the API's own counters (drops and evictions over the daemon's life).

```json
{"type": "status", "id": 1}
```

```json
{"type": "reply", "id": 1, "ok": true, "status": {
  "running": true, "pid": 1234, "version": "v0.4.0", "mode": "monitor", "source": "files",
  "trial": "", "kept": false, "kill": false, "learning": false,
  "rules": {"programs": 18, "resolved": 12, "executables": 15, "rules": 13,
            "file": "/etc/snitch/rules.toml", "overlay": "/etc/snitch/rules.d/local.toml"},
  "rulesError": "", "clients": 1, "dropped": 0, "entries": 42, "evictions": 0,
  "started": "2026-10-11T06:00:00Z", "counting": true,
  "dns": {"on": true, "seen": 120, "ignored": 2, "entries": 30,
          "names": 35, "compiled": 12, "evictions": 0}}}
```

`dns` reports the tap separately from the API counters. It is absent only on older daemons.
`on` says whether the tap is attached. Optional `reason` is `flag` (`-dns=false`) or the load or
attach error when the tap is off; with the tap on it is `no resolvers` when the resolver list is
empty or unreadable (the tap trusts no resolver and learns nothing until the file changes) or
`stats: <error>` when the counters could not be read.
`seen` counts answers seen and `ignored` rejected answers over the daemon's life; `entries`
counts cached addresses, `names` their live names, `compiled` live compiled allow entries,
and `evictions` address evictions (discarding a fifth name does not increment it).
An off tap retains address rules and reports its counters and sizes as zero:

```json
{"type": "reply", "id": 1, "ok": true, "status": {
  "running": true, "pid": 1234, "version": "v0.4.0", "mode": "monitor", "source": "files",
  "trial": "", "kept": false, "kill": false, "learning": false,
  "rules": {"programs": 18, "resolved": 12, "executables": 15, "rules": 13,
            "file": "/etc/snitch/rules.toml", "overlay": "/etc/snitch/rules.d/local.toml"},
  "rulesError": "", "clients": 1, "dropped": 0, "entries": 42, "evictions": 0,
  "started": "2026-10-11T06:00:00Z", "counting": true,
  "dns": {"on": false, "reason": "flag", "seen": 0, "ignored": 0, "entries": 0,
          "names": 0, "compiled": 0, "evictions": 0}}}
```

`counters` carries the kernel programs' own counters, read from their maps at the time of the
request: one object for the egress program (`egress`), one for the DNS tap (`dns`) and, on this
version, one for the daemon's socket-owner lookups (`owners`). It comes after `dns` (before
`hook`) in the status and is absent only on older daemons; every field above keeps its name,
type and meaning. Every value is a total since the kernel programs were loaded (a daemon
restart loads them anew and starts from zero). Every reader may read it, like the rest of
`status`.

Each object has `available`. When it is `true`, `contracts` holds every runtime-contract
counter of that program, zero included (a key is never omitted because its value is zero), and
the egress object also has `counters`, the program's own counters:

| object | key | counts |
|---|---|---|
| `egress.counters` | `decisions` | connections that reached the verdict chain |
| `egress.counters` | `addr_unreadable` | destinations the program could not read (allowed, no event) |
| `egress.counters` | `no_exe` | connections of a task with no executable file (decided as program 0) |
| `egress.counters` | `event_lost` | events lost to a full ring buffer (the verdict stands; complements `dropped`) |
| `egress.counters` | `owner_miss` | parked bytes the daemon could not bind to a program: booked to the `unknown` row (`origin: "unresolved"`) by the second owner lookup that did not find the socket. Counted by the daemon, not the kernel, which keeps this slot at zero |
| `egress.contracts` | `kill_slot` | the kill-switch slot was unreadable: allowed as `allow-stale` |
| `egress.contracts` | `control_slot` | the control slot was unreadable: allowed as `allow-stale` |
| `egress.contracts` | `rule_verdict` | a matched rule's verdict was neither allow nor deny: allowed in every mode, as `allow-monitor` with the rule id kept |
| `egress.contracts` | `mode` | the mode was neither monitor nor enforce: treated as monitor |
| `dns.contracts` | `name_shape` | a parsed name had no label, too many labels or a wire length at or beyond the limit: the packet passed, nothing learned |
| `dns.contracts` | `dot_range` | a label offset lay outside the name: the packet passed, nothing learned |

The tap's own counters stay in the `dns` object above; `counters.dns` has no `counters` map.

`owners` reports the socket-owner iterator the daemon runs to name the program behind bytes it
saw no connection for (`origin`, [snapshot](#snapshot)). With the iterator loaded, `counters`
holds the daemon's own totals since it started: `runs`, the owner lookups, and `bound`, the
cookies they bound to a program; the misses are the egress counter `owner_miss`. An iterator
that could not be loaded is `available` `false` with the reason, and such a daemon still books
parked bytes to `unresolved` after two lookups. The section is absent on a daemon without byte
counting (nothing is parked then).

**A non-zero contract counter indicates a defect: report it** (with the daemon's version and
the status reply). A contract is an assumption the kernel code rests on; a violation never
denies or drops anything, it resolves to allow (egress) or pass (DNS tap) and is counted here.
The five `egress.counters` are ordinary operating counts, not defects. See
`docs/c-hardening.md` for the contracts.

```json
"counters": {
  "egress": {"available": true,
             "counters": {"addr_unreadable": 0, "decisions": 51200, "event_lost": 0, "no_exe": 3, "owner_miss": 2},
             "contracts": {"control_slot": 0, "kill_slot": 0, "mode": 0, "rule_verdict": 0}},
  "dns": {"available": true, "contracts": {"dot_range": 0, "name_shape": 0}},
  "owners": {"available": true, "counters": {"runs": 40, "bound": 12}}}
```

When a program's counters cannot be read, its object says so instead of reporting zeros:
`available` is `false`, `reason` names the cause, and neither map is present. The status reply
is still sent. With the tap off, `counters.dns` carries the same reason as the `dns` object
(`flag`, or the load or attach error); a failed map read gives `snitch_stats: <error>` or
`dns_stats: <error>`:

```json
"counters": {
  "egress": {"available": true,
             "counters": {"addr_unreadable": 0, "decisions": 51200, "event_lost": 0, "no_exe": 3, "owner_miss": 2},
             "contracts": {"control_slot": 0, "kill_slot": 0, "mode": 0, "rule_verdict": 0}},
  "dns": {"available": false, "reason": "flag"},
  "owners": {"available": false, "reason": "load program: operation not permitted"}}
```

`hook` reports whether `bpf` is in the kernel's active LSM list (`/sys/kernel/security/lsm`)
so the daemon's hooks will be called. It comes last in the status (after `counters`) and is
absent only on older daemons; clients treat an omitted `hook` as not reported and show no
hook warning.

* `state`: `"active"`, `"inactive"`, or `"unknown"` (the LSM list could not be read).
* `pending`: optional boolean, present (`true`) only when `state` is `"inactive"` and the
  generated GRUB configuration already carries `bpf` (a reboot will activate it).
* `unsupported`: optional boolean, present (`true`) only when `state` is `"inactive"` and the
  running kernel's build configuration lacks `CONFIG_BPF_LSM=y`, so no reboot into this kernel
  can activate the hook.
* `reason`: fixed one-sentence explanation (`lsm.Hook.Sentence()`).

```json
"hook": {"state": "active", "reason": "kernel hook active"}
```

```json
"hook": {"state": "inactive", "pending": true, "reason": "kernel hook inactive: reboot to activate it; until then connections are neither seen nor blocked"}
```

```json
"hook": {"state": "inactive", "reason": "kernel hook inactive: bpf is not in the kernel's LSM list and the next boot is not configured for it; connections are neither seen nor blocked"}
```

```json
"hook": {"state": "inactive", "unsupported": true, "reason": "kernel hook unavailable: this kernel is built without BPF LSM support, so no reboot can activate it; connections are neither seen nor blocked"}
```

```json
"hook": {"state": "unknown", "reason": "kernel hook not checked: the kernel's LSM list could not be read"}
```

`tunnels` reports what the daemon knows about tunnels (Req 7.1, 7.3), the facts behind the
`tunnel` class of events and rows ([event](#event)). It comes last (after `hook`) and is absent
on older daemons and on a daemon without the classification; what each fact means for an
operator is in [`docs/daemon.md`](../docs/daemon.md#tunnels).

* `carriers`: the executables recognised as tunnel carriers by the process scan in use, sorted;
  `held`: the tun interfaces those carriers hold; `scanned`: when that scan started (RFC 3339),
  `""` while none is in use. The scan runs every 10 s.
* `interfaces`: the tunnel interfaces of the daemon's network namespace (layer-3 tun devices and
  kernel WireGuard), from the last interface read; a flow whose route leaves through one is
  `inner`. `wireguard` lists those that are kernel WireGuard and `note` says what snitch does not
  see of them; both are absent without kernel WireGuard.
* `holders`: `capabilities present` when the daemon has the capabilities the check of a tun
  holder needs and Yama does not forbid it, otherwise `not checked: <why>; only listed programs
  are carriers` (an unprivileged daemon, or Yama's `ptrace_scope` 3). The first says what the
  daemon has, not that the check works: AppArmor or seccomp can still refuse it, which shows as
  the problem below about a tun interface without a recognised holder.
* `partial`: `true` when the newest scan stopped early (a time or size bound): carriers beyond
  the cut are missing. `overBudget` and `slow` count route lookups since the daemon started that
  the lookup budget refused, or that the pump cut short; each answered not inner.
* `problems`: why the daemon knows less than it could, as observed by the newest scan and the
  last interface read: the list file and its lines (by line number, never quoting the file),
  the process table, the route watcher, a scan or read that has run longer than 10 s, a route
  lookup that has run longer than 1 s, and a tun interface the scan in use found no holder for
  (a container's VPN, a persistent device nobody holds, or a check the daemon's confinement
  refuses all look alike; that holder's traffic counts as ordinary unless the holder is listed). A problem
  about a listed program that is running comes and goes with that program.

The three lists are present when empty. Every string is cleaned for display and cut to at most
240 cells; each list shows at most 32 items, and the problems at most 32 and one more that counts
the rest, including the items cut from the lists.

```json
"tunnels": {"carriers": ["/usr/sbin/tailscaled"], "held": ["tailscale0"], "interfaces": ["tailscale0"],
            "holders": "capabilities present", "scanned": "2026-12-05T10:00:00Z"}
```

```json
"tunnels": {"carriers": [], "held": [], "interfaces": ["tailscale0", "wg0"], "wireguard": ["wg0"],
            "note": "kernel WireGuard (wg0): the kernel sends its encrypted transport itself, not through a program's socket call, so snitch's hooks are not expected to see, count or decide it; flows routed into it are marked inner",
            "holders": "not checked: the daemon lacks CAP_SYS_PTRACE and CAP_NET_ADMIN; only listed programs are carriers",
            "scanned": "2026-12-05T10:00:00Z",
            "problems": ["tunnel list /etc/snitch/tunnels ignored: not owned by root"]}
```

`identity` is the daemon's warning that a configured program's identity can be carried by
another file (see `docs/daemon.md`, "Program identity"): the lines the daemon logs, each cleaned
for display, one per program and exposed filesystem (ten at most, then a line counting the
rest), then one line of advice; or a single note when the check was skipped or stopped. It
follows the facts above in the status and is absent when there is nothing to say and on older
daemons. It informs; no verdict reads it.

```json
"identity": {"lines": ["warning: curl: on btrfs at /, /home: another file can carry this program's identity (btrfs subvolumes share one device and each numbers its inodes anew)",
                       "warning: a local user who can write somewhere on these filesystems can make another binary pass as these programs and get their rules (worked out from the kernel source, not demonstrated end to end); verdicts are unchanged and the daemon keeps running; keep user-writable space off these filesystems (docs/daemon.md, \"Program identity\"; tracked as identity-subvolume)"]}
```

`writeGate` is the write-gate fact: `true` once the daemon guards writes that loosen the rules
beyond the caller's uid (the planned `write-gate` change). No daemon sets it yet: it is absent
from every status today, and absent means not in effect. The terminal question is to offer its
allow answers only when it is `true`; the tray's Allow does not wait for it
(`docs/frontends.md`). Once set it reads:

```json
"writeGate": true
```

### rules

The effective rules in file order, base first, overlay after it, each with the file it came
from. `port` is the rule's single port, or 0 for any; a port-range rule (`port = "8000-8010"`
in the file) is reported with `port: 0` as well, since the view has one integer. `protocol` is
`tcp`, `udp` or `""` for any. `id` is dense in merged order and changes on every reload: it
names a rule in an event, never in a `rule.remove`. A name rule's `to` is the name as written
(`"github.com"`), whatever the number of addresses it currently matches.

```json
{"type": "rules", "id": 2}
```

```json
{"type": "reply", "id": 2, "ok": true, "rules": [
  {"id": 1, "program": "curl", "to": "1.1.1.1/32", "protocol": "tcp", "port": 443,
   "verdict": "allow", "note": "the enforce test's allowed address", "source": "/etc/snitch/rules.toml"},
  {"id": 2, "program": "any", "to": "203.0.113.0/24", "protocol": "", "port": 0,
   "verdict": "deny", "note": "TEST-NET-3", "source": "/etc/snitch/rules.toml"},
  {"id": 3, "program": "curl", "to": "9.9.9.9/32", "protocol": "tcp", "port": 443,
   "verdict": "deny", "note": "api check", "source": "/etc/snitch/rules.d/local.toml"}]}
```

### programs

The declared programs with their resolution state: `resolved` when at least one executable
maps to the program, `executables` how many do.

```json
{"type": "programs", "id": 3}
```

```json
{"type": "reply", "id": 3, "ok": true, "programs": [
  {"name": "curl", "paths": ["/usr/bin/curl"], "resolved": true, "executables": 1,
   "source": "/etc/snitch/rules.toml"},
  {"name": "claude", "paths": ["/home/*/.local/share/claude/versions/*"], "resolved": true,
   "executables": 2, "source": "/etc/snitch/rules.toml"}]}
```

### learned

The learned destinations of a daemon running with `-learn` (the same records `-learned` writes,
without touching its write cycle). Without learning the reply says so: `learning` is omitted
(false) and `text` is `learning is off`.

```json
{"type": "learned", "id": 4}
```

```json
{"type": "reply", "id": 4, "ok": true, "learning": true, "learned": [
  {"program": "curl", "path": "/usr/bin/curl", "addr": "9.9.9.9", "protocol": "tcp",
   "port": 443, "count": 3, "first": "2026-10-11T11:58:02Z", "last": "2026-10-11T12:00:01Z"}]}
```

```json
{"type": "reply", "id": 4, "ok": true, "text": "learning is off"}
```

A learned observation carries optional `name` too. Learning by name retains the name
instead of an address, so its always-present `addr` is `""`:

```json
{"type": "reply", "id": 4, "ok": true, "learning": true, "learned": [
  {"program": "curl", "path": "/usr/bin/curl", "addr": "", "name": "www.example.org",
   "protocol": "tcp", "port": 443, "count": 3,
   "first": "2026-10-11T11:58:02Z", "last": "2026-10-11T12:00:01Z"}]}
```

### snapshot

The connection table over a time window. `window` is required (no default): one of `15m`,
`30m`, `1h`, `24h`, `7d`; anything else is `unknown window 5m: want one of 15m, 30m, 1h, 24h,
7d`, nothing is `missing field: window`. The reply is served from a cache the summary pass
refreshes every 2 s, so a client in a request loop never holds the table's lock. Entries with
no activity in the window are left out; the counts and bytes in an entry are all-time totals,
`rate` is bytes per second over the last 10 s, `verdict` the last verdict seen.

```json
{"type": "snapshot", "id": 5, "window": "15m"}
```

```json
{"type": "reply", "id": 5, "ok": true, "window": "15m", "entries": [
  {"program": "curl", "path": "/usr/bin/curl", "addr": "1.1.1.1", "name": "www.example.org",
   "port": 443, "protocol": "tcp", "allowCount": 3, "denyCount": 0, "firstSeen": "2026-10-11T11:58:02Z",
   "lastSeen": "2026-10-11T12:00:01Z", "lastAllowed": "2026-10-11T12:00:01Z", "lastBlocked": "",
   "bytesSent": 184320, "rate": 512.5, "verdict": "allow-monitor"},
  {"program": "unknown", "path": "", "addr": "", "port": 0, "protocol": "",
   "allowCount": 0, "denyCount": 0, "firstSeen": "2026-10-11T06:00:04Z",
   "lastSeen": "2026-10-11T11:59:58Z", "lastAllowed": "", "lastBlocked": "",
   "bytesSent": 9216, "rate": 0, "verdict": "", "origin": "unresolved"}]}
```

Entries carry optional `name`, with the same meaning as an event; the address stays the
table key even when its name changes.

The second entry is the `unknown` row: bytes of sockets the daemon never saw connect and no
owner was ever found for (counted before their event arrived and left unclaimed, or a socket
nobody could name). It has no path and no address, so it never collides with an unmapped
executable's entry, which carries its path, and it carries `origin: "unresolved"`. Clients
show it as `unidentified`; the program value on the wire stays `unknown`.

Seven optional facts close an entry: `origin` and `comm` (Req 5.3), then the trace (Req 6.4), then
the tunnel class (Req 7.1, 7.4), then `exe`. A row that needs none sends none, and they come after
`verdict`, so every older field keeps its place:

* `origin` marks a row whose bytes were booked without an event, because the daemon looked the
  socket's owner up instead of seeing it connect: `inbound` for a connection a peer opened
  (this host sends the replies), `earlier` for a socket that existed before the daemon started,
  `unresolved` for the `unknown` row above. Such a row has no address, port or protocol, since
  no event named a destination, and it is separate from the program's event-made rows: a
  program's `inbound` row and its `earlier` row are two rows, each summed over all its sockets.
  An event-made row carries no `origin`. The owner's `program` and `path` are as an event's: a
  configured name, or `unknown` with the path for an executable outside the rules file. A
  client written before this fact keeps one row per program and destination, so it shows only
  one of a program's two origin rows, the last it received, and not their sum.
* `comm` is the process name of the row's most recent event that carries one (the event's
  `comm`); a row no event named a process for, including every row with an `origin`, sends
  none. A row whose `path` is empty is shown as `unidentified` with its `comm`: besides the
  `unknown` row, that is an event whose executable the kernel could not determine (the
  `no_exe` counter), which has nothing else.
* `trace` and `traceCut` are the process trace of the row's most recent event that carries one,
  exactly as that event carried it ([event](#event)): the ancestors of the connecting process,
  nearest first, and whether the kernel cut the chain at its depth. A row of bytes booked
  without an event, every row with an `origin`, sends none; an event without a trace does not
  erase the trace of the event before it, as with `comm`.
* `tunnel` and `tunnelVia` are the class of the row's most recent event, exactly as that event
  carried it ([event](#event)), and unlike `comm` and the trace an ordinary event clears them:
  a row has the class its last event had. A program whose flows to one destination went through
  an exit node and no longer do is ordinary from its first event after the switch; a carrier's
  row seen before the daemon's first scan is ordinary until its first event after it. Bytes are
  counted per socket and booked to the row of the socket's most recent event, and a row's bytes,
  earlier ones included, count under the row's class. One socket can carry both: Tailscale sends
  its encrypted packets to peers and its STUN probes to port 3478 from one UDP socket, so bytes of
  either kind are booked to whichever of the two rows that socket's most recent event belongs to.
  A row of bytes booked without an event (every row with an `origin`) carries no class.
* `exe` is the executable of the row, as on its events ([event](#event)); a row with an `origin`
  carries its owner's, as the kernel's owner lookup reported it. A row holds the events, counts
  and bytes of one identity: two executables outside the rules file that report the same path to
  the same destination and differ in `exe` are two rows (a package upgrade's old and new file,
  two containers, or a process that mounted its own binary over another program's path in a
  private mount namespace), while two files that share an identity (the cases under
  [event](#event)) share their rows. Key rows by `exe` as well as by program, path, destination
  and `origin`. A configured program's rows carry none, so the executables the rules file joins
  under one name share their rows, and so do the `unknown` row and an event's row whose
  executable the kernel could not determine. A client written before this fact keeps one row
  per program and destination, so of two such rows it shows the last it received, not both.

```json
{"program": "sshd", "path": "/usr/sbin/sshd", "addr": "", "port": 0, "protocol": "", "allowCount": 0, "denyCount": 0, "firstSeen": "2026-10-11T11:50:04Z", "lastSeen": "2026-10-11T11:59:58Z", "lastAllowed": "", "lastBlocked": "", "bytesSent": 4096, "rate": 0, "verdict": "", "origin": "inbound"}
```

```json
{"program": "unknown", "path": "", "addr": "10.1.2.3", "port": 443, "protocol": "tcp", "allowCount": 2, "denyCount": 0, "firstSeen": "2026-10-11T11:58:02Z", "lastSeen": "2026-10-11T12:00:01Z", "lastAllowed": "2026-10-11T12:00:01Z", "lastBlocked": "", "bytesSent": 0, "rate": 0, "verdict": "allow-monitor", "comm": "agent"}
```

```json
{"program": "unknown", "path": "/usr/sbin/tailscaled", "addr": "203.0.113.9", "port": 41641, "protocol": "udp", "allowCount": 120, "denyCount": 0, "firstSeen": "2026-12-05T09:58:02Z", "lastSeen": "2026-12-05T10:00:01Z", "lastAllowed": "2026-12-05T10:00:01Z", "lastBlocked": "", "bytesSent": 1048576, "rate": 2048, "verdict": "allow-monitor", "comm": "tailscaled", "tunnel": "transport", "exe": "0:24:1311042"}
```

```json
{"program": "unknown", "path": "/usr/bin/curl", "addr": "100.100.1.2", "port": 443, "protocol": "tcp", "allowCount": 2, "denyCount": 0, "firstSeen": "2026-12-05T09:59:40Z", "lastSeen": "2026-12-05T10:00:02Z", "lastAllowed": "2026-12-05T10:00:02Z", "lastBlocked": "", "bytesSent": 8192, "rate": 0, "verdict": "allow-monitor", "comm": "curl", "tunnel": "inner", "tunnelVia": "tailscale0", "exe": "0:24:1310977"}
```

```json
{"program": "unknown", "path": "/usr/bin/curl", "addr": "203.0.113.7", "port": 443, "protocol": "tcp", "allowCount": 0, "denyCount": 4, "firstSeen": "2026-10-11T11:58:02Z", "lastSeen": "2026-10-11T12:00:07Z", "lastAllowed": "", "lastBlocked": "2026-10-11T12:00:07Z", "bytesSent": 0, "rate": 0, "verdict": "deny-default", "comm": "curl", "trace": [{"pid": 4100, "program": "npm", "path": "/usr/bin/node"}, {"pid": 3990, "path": "/usr/bin/bash"}, {"pid": 3801, "path": "/usr/bin/konsole"}], "exe": "0:24:1310977"}
```

### subscribe

Turns the unsolicited stream on for this connection. Three options, each optional: `events`
(default true: `event` lines), `local` (default false: events with verdict `allow-local`, the
local network, are filtered out unless asked for), `summary` (default true: a `summary` line
every 2 s when something changed). A second `subscribe` replaces the options. `state` lines go
to every connection with at least one option on.

```json
{"type": "subscribe", "id": 6, "events": true, "local": false, "summary": true}
```

```json
{"type": "reply", "id": 6, "ok": true}
```

### unsubscribe

Turns the stream off; the connection stays open for requests.

```json
{"type": "unsubscribe", "id": 7}
```

```json
{"type": "reply", "id": 7, "ok": true}
```

### trial, keep, unkeep, end

The four verbs of `snitchd trial | keep | unkeep | end`, through the same seam, with the same
refusals: the daemon answers with the same text the command-line verb prints, as `text` (two
lines joined with `\n` where the verb prints two). Show `text` to the user; do not parse it.

`trial` needs `duration` (Go syntax, `1m` to `1h`, the verb's default of 10 min does not apply
here); `extend` moves a running trial's deadline; `yes` is the answer to the question the
daemon asks when no rules are loaded (the error text is the question; send the request again
with `"yes": true` to confirm). Both `trial` and `keep` refuse with `error` when the kernel hook
is inactive (`refused: kernel hook inactive: ...` or `refused: kernel hook unavailable: ...`,
checked first before any other check or write; `active` and `unknown` accept both as usual,
and `end` and `unkeep` are accepted in every hook state). Other `trial` refusals come back as
`error`: a trial already
running, enforce already kept, the kill switch set, learning on, a daemon started with `-mode`
(`the daemon runs with -mode, it does not follow trial files`), a duration out of bounds
(`trial duration 2h0m0s: must be between 1m0s and 1h0m0s`).

```json
{"type": "trial", "id": 8, "duration": "10m", "extend": false, "yes": false}
```

```json
{"type": "reply", "id": 8, "ok": true, "text": "enforce until 2026-10-11T14:12:00+02:00 (10m0s); end early: snitchd end\ntrial file: /var/lib/snitch/trial"}
```

```json
{"type": "error", "id": 8, "error": "No rules are loaded: every connection outside the local network will be denied for 10m0s. Start the trial? [y/N]"}
```

```json
{"type": "keep", "id": 9}
```

```json
{"type": "reply", "id": 9, "ok": true, "text": "enforce kept: /var/lib/snitch/enforce\nthe way back: rm /var/lib/snitch/enforce (or: snitchd unkeep, snitchd end, scripts/fail-open.sh)"}
```

```json
{"type": "unkeep", "id": 10}
```

```json
{"type": "reply", "id": 10, "ok": true, "text": "enforce unkept: /var/lib/snitch/enforce removed (monitor within 5 s)"}
```

```json
{"type": "end", "id": 11}
```

```json
{"type": "reply", "id": 11, "ok": true, "text": "trial ended: /var/lib/snitch/trial removed (monitor within 5 s)"}
```

`keep` outside a trial is `enforce can only be kept during a trial (snitchd trial starts one)`;
`unkeep` with nothing kept and `end` with nothing to end are replies, not errors (`nothing was
kept`, `already monitor: no trial, nothing kept`). The mode change itself arrives as a `state`
line a moment later (the daemon follows the files every 2 s).

### rule.add

Writes one rule into the overlay (`/etc/snitch/rules.d/local.toml`, see The overlay). Required:
`program` or `path`, `to`, `verdict`; optional `proto` (`tcp`, `udp`, default any), `port`
(default any), `note`. `program` names a program the effective rules declare; `path` is an
executable's absolute path instead, for a program nobody declared: the overlay then declares
one named after the path's base name (a suffix on collision). A path whose executable is
already mapped to a program is refused with `executable is program curl: use that name`. The
overlay is loaded, the rule appended, the union with the base validated (an invalid result is
refused and the file untouched) and written; the daemon's reload picks it up within 2 s and
every subscriber gets a `state` line with `rulesChanged: true`. `text` is the daemon's outcome
sentence (`rule added: <program> to <to> [proto] [port N] <verdict> (applies within 5 s)`); show
it, do not parse it. A missing one answers `missing field: program or path`, `missing field: to` or
`missing field: verdict`.

```json
{"type": "rule.add", "id": 12, "program": "curl", "to": "9.9.9.9/32", "proto": "tcp", "port": 443, "verdict": "deny", "note": "api check"}
```

```json
{"type": "reply", "id": 12, "ok": true, "text": "rule added: curl to 9.9.9.9/32 tcp port 443 deny (applies within 5 s)"}
```

`to` accepts an address, prefix or domain name. A name covers its subdomains and is allow
only; the grammar and shared-address semantics are in `examples/rules.toml`. Invalid values
are refused with `to %q: not an address, prefix or domain name`; a deny by name is refused
with `to %q: a deny by name is not supported (deny stays a timed trial)` (`%q` is the quoted
value). Neither refusal changes the overlay.

```json
{"type": "rule.add", "id": 12, "program": "curl", "to": "example.org", "verdict": "allow"}
```

```json
{"type": "reply", "id": 12, "ok": true, "text": "rule added: curl to example.org allow (applies within 5 s)"}
```

Optional `ttl` asks for a temporary rule: a duration string in whole seconds from `1m` to `24h`
inclusive (`"15m"`, `"1h30m"`, `"86400s"`). A daemon from version 1.4.0 checks it before it
writes anything; a request with any other `ttl` is an `error` with the request's id and
one of `ttl: must be between 1m and 24h` (zero, negative, out of range),
`ttl: must be whole seconds`, `ttl: not a duration such as 15m or 1h30m` or
`ttl: must be a string such as "15m"` (a number, `null`, any other JSON type). None of them
quotes the value. A `ttl` on any other request type is refused with
`ttl: only rule.add takes a time-to-live`. A daemon older than 1.4.0 ignores the field and
writes a permanent rule, so a client sends `ttl` only to a daemon whose `status.version` is at
least 1.4.0 (`docs/frontends.md`). The daemon saves temporary rules separately in
`temporary.json` in its state directory. Each absolute deadline survives daemon restarts.
The daemon checks deadlines every two seconds and before the first load. The effective rule
has `source: "temporary"` in `rules` and in an event's `rule`. Adding the same temporary key
again replaces it and sets a new deadline. The daemon refuses overlapping temporary keys
and any temporary rule that would also remove part of a wider deny.

```json
{"type": "rule.add", "id": 14, "program": "curl", "to": "203.0.113.7", "proto": "tcp", "port": 443, "verdict": "deny", "ttl": "15m"}
```

```json
{"type": "reply", "id": 14, "ok": true, "text": "temporary rule added: curl to 203.0.113.7/32 tcp port 443 deny until 2026-12-18T12:15:00Z (applies within 5 s)"}
```

```json
{"type": "rule.add", "id": 15, "program": "curl", "to": "203.0.113.7", "verdict": "deny", "ttl": "1d"}
```

```json
{"type": "error", "id": 15, "error": "ttl: not a duration such as 15m or 1h30m"}
```

### rule.remove

Removes one temporary or overlay rule by its key: `program`, `to`, and `proto` and `port` as they were
added (`proto` absent or `any` and `port` absent or 0 mean the any-proto, any-port rule).
When both sources hold the key, the daemon removes the temporary rule first and names it in the reply.
Required: `program`, `to`. A rule that lives in the deployed file is refused with the file to
edit (`edit /etc/snitch/rules.toml`); ids are never used, they change on every reload.
`to` accepts a domain name too, with the same invalid-destination refusal as `rule.add`.

```json
{"type": "rule.remove", "id": 13, "program": "curl", "to": "9.9.9.9/32", "proto": "tcp", "port": 443}
```

```json
{"type": "reply", "id": 13, "ok": true, "text": "rule removed: curl to 9.9.9.9/32 tcp port 443 (applies within 5 s)"}
```

```json
{"type": "rule.remove", "id": 13, "program": "curl", "to": "example.org"}
```

```json
{"type": "reply", "id": 13, "ok": true, "text": "rule removed: curl to example.org (applies within 5 s)"}
```

## Unsolicited lines

All carry `id: 0` and arrive only on a subscribed connection, interleaved with replies.

### event

One kernel decision, after dedupe (below). `program` is the configured name, or `unknown` for
an executable no program claims; `path` is the executable (what the kernel wrote for unknown
programs, else one `/proc` lookup, else `""`). `rule` is the rule behind the verdict or `null`.
`hook` is `connect` (TCP connect, UDP connect) or `sendmsg` (an unconnected UDP send). `cookie`
is the socket's cookie, the key the byte counter uses.

Optional `name` on an event, entry or observation is the name through which a compiled rule
matched, else the most recently learned name for the address; it is absent for an unknown
address. Names record this host's lookups, not a particular process's lookups: events with
names are readable by every local user, like addresses. The cache starts empty at daemon start
and is not persisted; TCP 53, DoH, DoT and `/etc/hosts` do not populate it.

```json
{"type": "event", "id": 0, "time": "2026-10-11T12:00:01.123456789Z", "program": "curl", "path": "/usr/bin/curl", "pid": 4242, "ppid": 4100, "comm": "curl", "addr": "1.1.1.1", "name": "www.example.org", "port": 443, "protocol": "tcp", "verdict": "allow-monitor", "rule": null, "hook": "connect", "cookie": 18446744073709551615}
```

```json
{"type": "event", "id": 0, "time": "2026-10-11T12:00:05.5Z", "program": "unknown", "path": "/usr/bin/dig", "pid": 4250, "ppid": 4100, "comm": "dig", "addr": "2620:fe::fe", "port": 53, "protocol": "udp", "verdict": "deny-rule", "rule": {"id": 3, "note": "api check", "source": "/etc/snitch/rules.d/local.toml"}, "hook": "sendmsg", "cookie": 9007199254740993, "exe": "0:24:1312518"}
```

The seven verdicts:

| `verdict` | meaning | `rule` |
|---|---|---|
| `allow-local` | the destination is on the local network: allowed in the kernel program, no rule can change it (filtered out unless `local` was subscribed) | null |
| `allow-rule` | an allow rule matched | set |
| `deny-rule` | a deny rule matched; denied in monitor mode too | set |
| `allow-monitor` | no rule matched, monitor mode: allowed and reported | null |
| `deny-default` | no rule matched, enforce mode (a trial or kept enforce): denied | null |
| `allow-stale` | the daemon's heartbeat is stale: the kernel allows everything (fail-safe 3) | null |
| `allow-kill` | the kill switch is set: the kernel allows everything (fail-safe 4) | null |

Two optional facts close an event (Req 6.1-6.3); an event without a trace sends neither, and
both come after `cookie`, so every older field keeps its place. The trace tells which process
tree started the connection, so a build tool's `curl` is told from one nobody started:

* `trace` is the chain of ancestor processes of the connecting process, nearest first: from the
  parent of the connecting process upward, each captured at the moment of the decision, at most
  eight (the kernel's fixed depth). The connecting process itself is the event (`pid`, `comm`,
  `path`); the trace starts above it. The kernel records each ancestor with the identity of its
  executable (inode and device), and the daemon names the ancestor by that identity: `program`
  is the configured name of a program the rules file maps the executable to, and `path` is the
  executable's path as the daemon remembers it for that identity, read from `/proc` when the
  daemon first meets the executable while the ancestor lives. So an ancestor the daemon
  remembers is still named after it exited (Req 6.2), and one whose executable the daemon did
  not learn of while it lived keeps its pid, with its `program` when it has one. `program` is
  by the identity the kernel read; `path` comes from `/proc` by the pid on that one read, which
  is not compared with the identity, so a pid reused or exec'd since the decision gives the
  step the path of another executable. A step is `{"pid": N}` alone for an ancestor nobody
  could name: nothing is invented. `pid` is the ancestor's process id in the daemon's own pid
  namespace, the host's.
* `traceCut` is `true` when the chain goes on above the last step: the kernel stopped at the
  fixed depth. It is absent for a chain that ended by itself and for an event without a trace.

An event has no trace when the kernel could not capture it (the event is served all the same,
Req 6.6) or when the process has no ancestor to list: a process directly under init, as the
main process of a system service is, has none, because the chain stops at init.

Two more optional facts follow the trace: the event's tunnel class (Req 7.1, 7.4). An ordinary
flow sends neither.

* `tunnel` is `transport` for a tunnel carrier's encrypted traffic to its peer (Tailscale,
  WireGuard in user space, OpenVPN, or a program the operator lists), or `inner` for a flow whose
  route leaves through a tunnel interface, which is the application's own traffic inside the
  tunnel. A carrier's DNS, STUN, control plane and traffic to the local network are ordinary.
* `tunnelVia` is the tunnel interface an `inner` flow's route leaves through; it comes with
  every `inner` and never with `transport`. Show it beside the mark ("inner via tailscale0"):
  `inner` says where the route leads, not that a tunnel daemon carries the traffic on.

The daemon classifies each event after the kernel decided it: no rule, no verdict and no mode
reads the class (Req 7.7), and a rule applies to transport as to any other connection. The
class follows the route an unmarked socket would get, so it can be wrong for a socket bound to
a device; what is and is not visible, and why, is in
[`docs/daemon.md`](../docs/daemon.md#tunnels).

`exe` closes an event: the identity of the executable as the kernel put it on the event, the
device of its filesystem (`major:minor`, as in the mount table) and its inode number, sent for a
program outside the rules file (`program` is `unknown`) whose executable the kernel identified.
Compare it as an opaque string. Two files of one ordinary filesystem that exist at the same time
have different values; at least three cases give two files one value. The subvolumes of one btrfs
filesystem share its device and each numbers its inodes anew, so a user who can create a
subvolume can create files until one has the inode number of another program's file. An overlayfs
whose layers lie on different filesystems, mounted without `xino`, can show one value for two of
its files. A deleted file's inode number can be given to a later file. This identity is the one the
daemon already matches the rules file's executables by, not one the row key adds. A process can
choose the path it reports (by mounting its own binary over another program's path in a private
mount namespace); that does not change this value. A configured program's event carries none:
the rules file names it, whichever of its executables ran. No rule, verdict or mode reads it
(Req 7.7).

```json
{"type": "event", "id": 0, "time": "2026-12-05T10:00:01Z", "program": "unknown", "path": "/usr/sbin/tailscaled", "pid": 812, "ppid": 1, "comm": "tailscaled", "addr": "203.0.113.9", "port": 41641, "protocol": "udp", "verdict": "allow-monitor", "rule": null, "hook": "sendmsg", "cookie": 5121, "tunnel": "transport", "exe": "0:24:1311042"}
```

```json
{"type": "event", "id": 0, "time": "2026-12-05T10:00:02Z", "program": "unknown", "path": "/usr/bin/curl", "pid": 5301, "ppid": 5300, "comm": "curl", "addr": "100.100.1.2", "port": 443, "protocol": "tcp", "verdict": "allow-monitor", "rule": null, "hook": "connect", "cookie": 5122, "trace": [{"pid": 5300, "path": "/usr/bin/bash"}], "tunnel": "inner", "tunnelVia": "tailscale0", "exe": "0:24:1310977"}
```

```json
{"type": "event", "id": 0, "time": "2026-10-11T12:00:07Z", "program": "unknown", "path": "/usr/bin/curl", "pid": 4121, "ppid": 4100, "comm": "curl", "addr": "203.0.113.7", "port": 443, "protocol": "tcp", "verdict": "deny-default", "rule": null, "hook": "connect", "cookie": 4242, "trace": [{"pid": 4100, "program": "npm", "path": "/usr/bin/node"}, {"pid": 3990, "path": "/usr/bin/bash"}, {"pid": 3801, "path": "/usr/bin/konsole"}], "exe": "0:24:1310977"}
```

```json
{"type": "event", "id": 0, "time": "2026-10-11T12:00:09Z", "program": "unknown", "path": "/usr/bin/curl", "pid": 5120, "ppid": 5119, "comm": "curl", "addr": "203.0.113.7", "port": 80, "protocol": "tcp", "verdict": "deny-default", "rule": null, "hook": "connect", "cookie": 4243, "trace": [{"pid": 5119, "path": "/usr/bin/make"}, {"pid": 5118, "path": "/bin/sh"}, {"pid": 5117, "path": "/usr/bin/python3"}, {"pid": 5116, "path": "/bin/sh"}, {"pid": 5115, "path": "/usr/bin/ninja"}, {"pid": 5114, "path": "/bin/sh"}, {"pid": 5113, "path": "/usr/bin/cmake"}, {"pid": 5112, "path": "/usr/bin/bash"}], "traceCut": true, "exe": "0:24:1310977"}
```

### summary

Every 2 s, the table rows that changed since the last summary (the same `Entry` shape as a
snapshot); nothing changed, nothing sent. `since` is the previous summary's time. A `dropped`
field exists in the shape for a future count and is omitted today: drops travel as the
`dropped` line.

```json
{"type": "summary", "id": 0, "since": "2026-10-11T12:00:00Z", "entries": [
  {"program": "curl", "path": "/usr/bin/curl", "addr": "9.9.9.9", "port": 443, "protocol": "tcp",
   "allowCount": 4, "denyCount": 0, "firstSeen": "2026-10-11T11:58:02Z",
   "lastSeen": "2026-10-11T12:00:01Z", "lastAllowed": "2026-10-11T12:00:01Z", "lastBlocked": "",
   "bytesSent": 185344, "rate": 102.4, "verdict": "allow-monitor"}]}
```

### state

A mode, trial or rules change, to every subscribed connection. `mode` is `monitor` or
`enforce`; `trial` the deadline (RFC 3339, UTC) or `""`; `kept` whether enforce is kept;
`rulesChanged` true when the line announces a reload (`reason: "rules reloaded"`, the mode
unchanged). The reasons a mode change carries are the daemon's own log reasons: `trial until
<deadline>`, `trial ended at its deadline`, `trial ended at boot`, `trial ended by the
operator: file removed`, `enforce kept`, `enforce unkept: file removed`, `trial file
unreadable: ..., removed`. For a trial that ended, the spent file is cleared first, so the line
carries `trial: ""` and the reason names how it ended.

```json
{"type": "state", "id": 0, "mode": "enforce", "trial": "2026-10-11T12:10:00Z", "kept": false, "rulesChanged": false, "reason": "trial until 2026-10-11T14:10:00+02:00"}
```

```json
{"type": "state", "id": 0, "mode": "monitor", "trial": "", "kept": false, "rulesChanged": true, "reason": "rules reloaded"}
```

### dropped

A client that does not read fast enough loses messages instead of slowing the daemon: each
connection has a queue of 1024 messages, and what does not fit is dropped and counted. The
count arrives as its own line before the next message that is delivered, then resets. A
client that sees one should request a `snapshot` to resync.

```json
{"type": "dropped", "id": 0, "count": 17}
```

## Field names against the Python client

The Python client (`snitch` in the repository root) reads Little Snitch's web UI shapes. Where
a field maps, the API keeps the name, so the TUI's views port field for field:

| Little Snitch (Python client) | API | note |
|---|---|---|
| `statistics.bytesSent` | `bytesSent` | all-time bytes of the entry |
| `statistics.lastAllowed` | `lastAllowed` | RFC 3339 here, epoch there |
| `statistics.lastBlocked` | `lastBlocked` | RFC 3339 here |
| `statistics.deepAllowCount` | `allowCount` | |
| `statistics.deepDenyCount` | `denyCount` | |
| `primaryExecutable` | `path` | the executable; `program` is its configured name |
| `ipAddress` | `addr` | |
| `port`, `protocol` | `port`, `protocol` | `protocol` is `tcp` / `udp` |
| `statistics.bytesReceived` | none | egress only (fail-safe 1) |
| `viaExecutable` | `trace` | the process tree that started the connection, nearest first: an array of steps, each a `pid` with the ancestor's `program` and `path` when the daemon could name it; the example is under [event](#event) |
| none | `traceCut` | `true` when the chain goes on above the last of the eight steps a trace holds; the example is under [event](#event) |
| `remoteName` | `name` | optional; matched rule name, else the most recently learned name |
| none | `tunnel`, `tunnelVia` | optional; the tunnel class of an event or a row (`transport` or `inner`) and the interface of an inner one; the examples are under [event](#event) |
| none | `exe` | optional; the executable's identity for a program outside the rules file, part of a row's key; under [event](#event) and [snapshot](#snapshot) |

## Limits and timing

| what | value |
|---|---|
| request line | 64 KiB inclusive (65536 bytes); a longer line is an error and discarded, the connection stays |
| reply line (client side) | unbounded by the request limit: a `snapshot` of a full table is one line of several MiB; the shipped clients read daemon lines up to 32 MiB |
| queue per client | 1024 messages; what does not fit is dropped and reported with a `dropped` line |
| write deadline | 5 s; a client slower than that is closed |
| clients | 64; the 65th gets `too many clients` and is closed |
| event dedupe | 10 s: the same key (program or path, executable, address, port, protocol) with the same verdict and the same tunnel class is sent once per 10 s, counted every time; a verdict change or a class change is sent at once. The anchor is the last event sent, so a steady stream re-emits once per window |
| summary | every 2 s, only the rows that changed; the same pass refreshes the snapshot caches |
| windows | `15m`, `30m`, `1h`, `24h`, `7d`, summed from minute buckets (up to 1 h) or hour buckets (beyond); bucket-aligned: the oldest partial bucket is excluded, so `15m` covers 14 to 15 minutes of wall time and `24h` 23 to 24 hours |
| rate | bytes of the last 10 s divided by 10 |
| table | 4096 entries; one more evicts the entry seen longest ago and counts it in `evictions`; entries idle for 7 days are removed |
| cookies | a socket cookie idle for 10 min (no bytes, no event) is forgotten; its entry's totals stay |
| unknown bytes | bytes of a cookie the daemon never saw connect are parked until an owner lookup names the socket: they are booked to the owner's row with its `origin`, and the bytes that follow go there too. A cookie the second lookup does not find goes to the `unknown` row (`origin: "unresolved"`); the 2 s sweeps do not age parked bytes |
| DNS cache | 8192 addresses x 4 names; host-wide, empty at daemon start |
| compiled name entries | 16384; file rules win capacity, compiled entries are evicted to make room |
| DNS TTL | clamped to 60 s..24 h; expired compiled entries are removed on the 2 s sweep |
| rules per exact name | 8 protocol/port combinations (`rules.NameSlots`); any-proto with a port counts twice, a port range counts per port |
| byte counting | per socket on egress, swept every 2 s; `counting: false` in `status` when the counter could not attach (bytes stay 0, everything else works) |

## The overlay

Rules written over the API go to `/etc/snitch/rules.d/local.toml` (`-overlay`; `-overlay ""`
means none). It has the rules file's format (`examples/rules.toml`), may name programs the
deployed file declares, and declares its own for executables added by `path`. The daemon
merges it over `/etc/snitch/rules.toml` on every load:

* **Precedence is per base rule, whole.** An overlay rule replaces every base rule whose
  expanded keys it touches: an any-proto overlay rule for a port removes the base's tcp and
  udp rules for that key alike, and an overlay rule for `curl -> 9.9.9.9/32` replaces a base
  rule for the same key entirely. Nothing residual is synthesised (no "base rule minus the
  overlay's part"): what you see in `rules`, with its `source`, is what the kernel has.
* **Remove by key, not by id.** `rule.remove` names `program`, `to`, `proto`, `port`; ids are
  dense in merged order and change on every reload. A rule from the deployed file is refused
  with `edit /etc/snitch/rules.toml`.
* **Port ranges** are reported with `port: 0` in `rules` (the view has one integer); the rule
  still applies to its range.
* **Invalid overlay.** At startup the daemon runs with the base alone and reports it in
  `status.rulesError`; on a reload the previous rules stay and `rulesError` is set until the
  next successful full reload. A write that would make the union invalid is refused and the
  file untouched.
* `snitchd check -rules F` validates the base alone; it does not merge the overlay.
