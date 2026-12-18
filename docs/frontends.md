# Front ends: building your own on the snitch backend

`snitchd` is the backend, and its API socket is open to every local user. The front ends this
include `snitch tray` and the terminal commands `snitch watch` and `snitch ask`.
All three use the public API. The optional desktop packages add session
integration. The commands themselves ship in the base package.
The reference for every line on the wire is [`examples/api.md`](../examples/api.md); this
guide says how a front end uses it. A complete example, with nothing but the `snitch` package,
is [`scripts/frontend-example.sh`](../scripts/frontend-example.sh), reproduced at the end.

A front end is an ordinary user's program. It connects to the daemon's Unix socket, reads,
and writes one thing only: the rule the operator gave as an answer to a question. It never
edits a file, never loads a kernel program and decides nothing - the kernel decides, the
daemon serves the facts, the front end shows them and carries the operator's answer back.

## Connect

* The socket is `/run/snitch/api.sock` (mode 0666, in a directory every user can search; the
  daemon's `-api` moves it). The protocol is JSON lines: one object per line, both ways. A
  request carries an `id` greater than 0; the daemon answers every request line with exactly
  one `reply` or `error` carrying the same `id`; lines it pushes carry `id: 0`.
* Connect as the user who runs the front end. The daemon takes the role from the connection's
  peer credentials (`SO_PEERCRED`) once, when the connection opens: root and the operator
  write, everyone reads ([Find the operator](#find-the-operator)).
* A request line is at most 64 KiB; read the daemon's lines up to 32 MiB (a `snapshot` of a
  full table is one line). At most 64 clients connect at a time; a client that does not read
  for 5 s is closed.
* Check that the socket belongs to uid 0 before writing anything to it, as the shipped
  clients do: a socket another user planted is not the daemon.
* Without a JSON library, or from a script, `snitch api` does the connection for you:
  `snitch api [-api PATH] [-follow] [LINE...]` sends the request lines it is given (as
  arguments, or the lines of standard input) as the calling user, prints every line the daemon
  sends, and exits 0 once each request has its answer. With `-follow` it stays connected and
  keeps printing the pushed lines until `SIGINT` or `SIGTERM`. It exits 1 when the daemon is
  unreachable, does not answer within 5 s, or closes the connection first, and it refuses a
  socket that is not owned by uid 0 ([tui.md](tui.md), the `api` row).

## Requests a front end sends

| request | what it is for |
|---|---|
| `status` | the daemon's facts from memory: mode, trial, kept, kill switch, the rules count and the last rules error, the kernel hook, the version. A front end shows them, and shows them again after every reconnect. |
| `rules` | the effective rules, each with the file it came from. A front end reads them before it asks, to know whether a rule already covers a question, and again when the daemon says the rules changed. |
| `programs` | Program names and paths used to match rules against a connection. Refresh alongside `rules`. |
| `snapshot` | the connection table over a window (`window` is required: `15m`, `30m`, `1h`, `24h`, `7d`). A front end shows it, or finds in it the oldest question nothing has decided. |
| `subscribe` | turns the pushed stream on for the connection: `event` lines, a `summary` every 2 s, and the `state` lines. |
| `rule.add` | the one write a front end makes: the rule the operator answered with, stored in the overlay or, with a lifetime, in the temporary store. |

The tray sends `status`, `subscribe` and `rule.add`. Both `snitch watch` and `snitch ask`
read `rules` and `programs`. The latter also reads a `snapshot`. The reader requests `learned` and
`unsubscribe` are documented in the reference and a front end may use them; the trial verbs
and `rule.remove` belong to the terminal UI, which the operator drives with its own keys and
confirmations, not to a front end
([What a front end must never do](#what-a-front-end-must-never-do)).

## Read the state

Send `{"type":"status","id":1}`. The reply's `status` object is what the tray's icon and menu
are made of: `running`, `pid` and `version`; `mode` (`monitor` or `enforce`), `trial` (the
deadline, or `""`), `kept` and `source`; `kill`, the kill switch; `learning`; `rules` with the
counts and the two file names; `rulesError` (`""`, or the last failed reload); `started`,
`counting`, `dns`, `counters`; and `hook`, the kernel hook's state with its one-sentence
`reason`. A fact the daemon omits is not reported by it: an older daemon sends no `hook`, and
a front end shows no hook warning then. `counters.owners` is the daemon's socket-owner
lookups: available with its own totals `runs` and `bound`, or unavailable with a `reason` (the
iterator could not be loaded; such a daemon still books parked bytes to the `unresolved` row
after two lookups), and the egress counter `owner_miss` counts those bookings; a daemon without
byte counting sends neither the section nor the count. `tunnels` is what the daemon knows about
tunnels: the recognised `carriers`, the tunnel `interfaces`, a `note` when kernel WireGuard is
present, whether the daemon has the capabilities to check tun holders (`holders`: having them
does not prove the check works), and its `problems`
([the reference, `status`](../examples/api.md#status)). `identity`, absent when there is
nothing to say, carries the lines of the [program identity](daemon.md#program-identity)
warning, ready to show; it informs and changes no verdict.

The tray asks for the state when a connection opens and every 5 s after, and it shows one
state at a time, the first that holds of: daemon not running, kernel hook inactive, kill
switch set, rules error, kept enforce, a trial, monitor ([tray.md](tray.md)). A daemon that
accepts the connection and then stays silent is shown as not running too.

A `state` line arrives on every subscribed connection whenever the mode, a trial or the rules
change. It carries the new `mode`, `trial` and `kept`, `rulesChanged` (`true` when the line
announces a reload) and the daemon's own `reason`. The line says that something changed; read
`status` (or `rules`) again for the rest.

The rows of a `snapshot` and of a `summary` carry optional facts
([the reference, `snapshot`](../examples/api.md#snapshot)). `origin` is on a row whose bytes
the daemon booked without an event, because it looked the socket's owner up instead of seeing
it connect: `inbound` (a connection a peer opened), `earlier` (a socket that existed before
the daemon started) or `unresolved` (no owner was ever found). Such a row has no address,
port or protocol, and a program's `inbound` row and its `earlier` row are two rows.
`comm` is the process name of the row's most recent event that carries one. Show a row whose
`path` is empty as `unidentified`, with its `comm` when it has one: that is the
`origin: "unresolved"` row and the row of an event whose executable the kernel could not
determine. `trace` and `traceCut` are the process trace of the row's most recent event that
carries one, as an event's ([below](#subscribe)). `tunnel` and `tunnelVia` are the tunnel class
of the row's most recent event, an ordinary one included, so a row's class can change and its
bytes go with it. `exe` is the identity of the row's executable, as the kernel reported it, on
the rows of programs outside the rules file: a row holds one identity's events and bytes, so two
executables that report the same path to the same destination (a package upgrade's old and new
file, two containers, a process that put its own binary at another program's path) are two rows
with the same program, path and destination and two values of `exe`, unless their files share
an identity ([the reference, `event`](../examples/api.md#event), names the cases). Key rows by
program, path, destination, `origin` and `exe`; compare `exe` as an opaque string, and tell two
such rows apart by it: nothing in their order says which file is which. A socket's bytes go to
the row of its latest event, so one socket's transport and ordinary bytes can land on each
other's rows ([the limits](daemon.md#limits)). A daemon older than a fact does not send it, and
a row that needs none sends none.

## Subscribe

Send `{"type":"subscribe","id":2,"summary":false}` for events and `state` lines without the
summaries; the reply is `{"type":"reply","id":2,"ok":true}`. Three options, each optional:
`events` (default `true`), `local` (default `false`: events with the verdict `allow-local` are
left out) and `summary` (default `true`). A second `subscribe` replaces the options;
`state` lines go to every connection with at least one option on. A `false` option has to be
written literally, as above: the API's own request type omits what is false.

From the reply on, the daemon's lines arrive on the same connection, replies and pushes
interleaved: `event` (one kernel decision), `summary` (every 2 s, the table rows that
changed), `state`, and `dropped` (you lost messages: read a `snapshot` to resync). Read the
connection continuously - each connection has a queue of 1024 messages, and what does not fit
is dropped, not delayed. The daemon sends the same event (same program, executable,
destination, protocol and port, same verdict) once per 10 s, so one connection is reported once
in that window, not constantly. An event of a program outside the rules file carries the same
`exe` as its row.

An `event` line carries the process trace as two optional facts
([the reference, `event`](../examples/api.md#event)). `trace` is the chain of ancestor
processes that started the connection, nearest first, at most eight steps: each is
`{"pid": N}` with the ancestor's `program` (a configured name) and `path` when the daemon could
name it, and the pid alone when nobody could; nothing is invented. The connecting process is
the event itself (`pid`, `comm`, `path`); the trace starts with its parent. `traceCut` is
`true` when the chain goes on above the last step. Show a question's trace as the ancestry of
its connection, innermost first, with a mark for a cut; a row carries the trace of its most
recent event that has one, to show beside the row. An older daemon sends neither fact, and an
event without a trace sends neither: show nothing for it. That is not only a kernel that could
not capture the chain (the event is complete all the same): a process directly under init, as
the main process of a system service is, has no ancestor above pid 1 to list, because the
chain stops at init.

An `event` line also carries its tunnel class as two optional facts, absent for an ordinary
flow: `tunnel` is `transport` (a tunnel daemon's encrypted traffic to its peer: count it apart,
or the tunnelled traffic counts twice) or `inner` (a flow whose route leaves through a tunnel
interface), and `tunnelVia` names that interface beside every `inner`; show it ("inner via
tailscale0"), since `inner` says where the route leads, not who carries the traffic on. The class
changes no verdict: a rule applies to transport as to any other connection
([the reference, `event`](../examples/api.md#event)).

When the daemon is gone the connection ends; the tray reconnects on its own, waiting 1 s the
first time and at most 30 s, and asks for the state again as soon as it is back.

## Which events are questions

The policy is `internal/ask` (`From`, `RuleFor`, the queue); in words, in the order a front
end applies it:

1. **Only two verdicts mean that no rule decided**, and only they ask: `allow-monitor`
   (monitor mode: the connection was allowed and reported) and `deny-default` (a trial or kept
   enforce: the connection was denied). The other five never ask: `allow-local` is the local
   network, `allow-rule` and `deny-rule` mean a rule decided, `allow-stale` and `allow-kill`
   mean the kernel allows everything (the daemon's heartbeat is stale, or the kill switch is
   set). A front end started to ask about denied connections only asks for `deny-default`
   (the tray's `-ask enforce`). An `allow-monitor` event whose `tunnel` is exactly
   `transport` asks nothing: the application's own flow through the tunnel is the one to ask
   about. A `deny-default` one asks as any other, and `inner` or any other value changes
   nothing. The label has limits a local program can use to get its connections labelled
   transport ([daemon.md, the limits](daemon.md#limits)); in monitor mode those connections ask
   nothing, while its connections labelled otherwise ask as usual.
2. **A destination on the local network never asks**, even though the kernel allows it before
   any rule and never reports it with these verdicts: `10.0.0.0/8`, `172.16.0.0/12`,
   `192.168.0.0/16`, `169.254.0.0/16`, `127.0.0.0/8`, `fc00::/7`, `fe80::/10` and `::1`; an
   IPv4-mapped IPv6 address is judged by its IPv4 form (today's kernel program turns it into
   that form before the daemon sees it; the rule holds for any daemon that sends the mapped
   form, so check for it). An address that is not an IP address asks nothing either.
3. **A question has a key**: who (the program's configured name, or the executable's `path`
   when the program is `unknown`), the destination (the event's `name` when it has one, else
   its `addr`), the protocol and the port. Two addresses behind one name are one question.
   The tray keeps one question open and at most 32 waiting, the oldest first; a key that is
   open, waiting or settled does not ask again - a settled one for 10 minutes, unless the
   question ended without the operator's decision (the daemon was lost, the note was taken
   back): then it may ask again at once.
4. **A program that is `unknown` and has no `path` cannot be named in a rule.** `unknown` is
   the wire name of a program outside the rules file: no declared program claims its
   executable, so the event carries the executable's `path` instead, and a rule for it names
   that path (in later increments the clients label a row without a path `unidentified`; on
   the wire the name stays `unknown`). With neither, show the question and offer no answer
   (`ask.Answerable` says so; the daemon would refuse the request with `missing field:
   program or path`).
5. **What changes makes questions end, never begin.** When a `state` line says the rules
   changed, the tray drops its waiting questions and closes the open one. The terminal
   question checks the new rules with `table.Cover` and closes if a rule covers it.
   A mode change drops the tray's waiting questions whose verdict no longer fits. When
   the daemon is lost or the tray cannot show questions, it drops all of them.

The question itself shows the program (its name, or the path for an `unknown` one), the
destination with its name when the event has one, the protocol and the port, and the verdict
(`deny-default` says the connection was blocked; `allow-monitor` says it was allowed and not
yet decided on).

The terminal question uses the same policy for a snapshot. It picks the earliest
`firstSeen` among uncovered rows, optionally restricted to one question key. It shows
the process trace nearest ancestor first and ignores keys for the first 600 ms. A reader
sees who may answer. The operator can press `x` to block or `X` for a temporary block
when the daemon supports it. Escape leaves the question for later. A refusal leaves the
question open with the daemon’s reason. Only another explicit answer sends a new request.

## Answer with a rule

An answer is one `rule.add`. `ask.RuleFor` builds it from the event, and a front end builds
the same:

| answer | `to` | `verdict` |
|---|---|---|
| Block | the event's address, also when a name is known: the API refuses a deny by name | `deny` |
| Allow | the event's name when it has one (its subdomains included), else its address | `allow` |

`program` is the configured name; for an `unknown` program send `path`, the executable's
absolute path, and the overlay declares a program named after the file. `proto` and `port`
are the event's (`tcp` or `udp`; `port` 0 means any). `note` says who wrote the rule and when
(the tray writes `snitch tray <date> <time>`); it is the operator's way to find the rule
later. For the event of a blocked connection to `8.8.4.4` by `curl` over TCP port 443:

```json
{"type": "rule.add", "id": 3, "program": "curl", "to": "8.8.4.4", "proto": "tcp", "port": 443, "verdict": "deny", "note": "snitch tray 2026-11-29 10:12"}
```

```json
{"type": "reply", "id": 3, "ok": true, "text": "rule added: curl to 8.8.4.4/32 tcp port 443 deny (applies within 5 s)"}
```

`text` is the daemon's outcome sentence: show it, never parse it. An `error` carries the
reason the same way (`missing field: program or path`, `to "example.org": a deny by name is
not supported (deny stays a timed trial)`, `executable is program curl: use that name`,
`rule.add: write requires the operator`), and nothing was written. The rule lands in the
overlay `/etc/snitch/rules.d/local.toml`, never in the deployed file; the daemon reloads
within 2 s, tells every subscriber with a `state` line (`rulesChanged: true`), and the rule
applies within 5 s. A deny rule applies in monitor mode too.

Send it once, for the operator's answer to the open question and for nothing else. The
tray sends it when a button is pressed, shows the daemon's answer as a notice, and never
retries by itself: a refusal or 10 s of silence mean "rule not added", and the same
connection may ask again at once.

The tray offers both answers. A front end may ship with Block and Later only - the terminal
question of the Hyprland package does - and its Allow keys then wait for a `writeGate` fact in
`status` that no daemon sets today; this guide will say so when one does.

A temporary answer is the same `rule.add` with `ttl`, a duration string in whole seconds from
`1m` to `24h` inclusive (`"ttl": "15m"`; the `temporary` key of the user's configuration has
the same bounds). Send `ttl` only when the `status` reply's
`version` is at least `1.4.0`, and otherwise offer no temporary answer: an older daemon ignores
a field it does not know and writes the rule as a permanent one. `api.AcceptsTTL` makes the
comparison: the three numbers after an optional `v`, a `-` or `+` suffix ignored; `dev` (a
plain build) and an unreadable version count as older. A `ttl` the daemon refuses comes back as
an `error` naming `ttl` and the reason, and nothing was written
([`examples/api.md`](../examples/api.md), rule.add).

## Find the operator

Who may answer is the daemon's decision, made from two facts: uid 0 writes, and so does the
one user named on the first line of `/etc/snitch/operator`. That file must be a regular file
owned by root and not writable by group or others (0644 is right); otherwise the daemon
ignores it with one journal line and root alone writes. No file means the same. The daemon
reads it when it starts and again when the file changes; a connection keeps the role it was
given, so reconnect after the file changes. [`scripts/setup.sh`](../scripts/setup.sh) creates
the file as root.

The role is the account's, not the program's. The daemon sees the uid of a connection and
nothing else about the caller, so until the planned `write-gate` change any process running
under the operator's account - or root's - can send `rule.add` itself, an allow or a deny.
That is why a front end adds no allow path: one that offers no Allow key gives the account no
ability it lacks. This guide changes nothing about who may write.

A front end only guesses, to decide whether to offer the answer; the guess grants nothing.
The tray's guess (`client.Role`): uid 0 is the operator; otherwise the file's first line,
trimmed, must equal the user's name, and the file must pass the daemon's two rules above and
be readable by the user (0644, as the deployment creates it). Any doubt - no file, unreadable,
loose permissions, another name - makes the user a reader, and the question then says that
only the operator can decide and offers no button.

A write from a reader is refused before anything changes, with `rule.add: write requires the
operator`, and the refusal is journaled like an accepted write. The tray, refused once, acts
as a reader from then on.

## What a front end must never do

* **Change a mode, start or end a trial, keep or unkeep enforce, or touch the kill switch** -
  not on a timer, not on its own, not because a rule was refused. These are the operator's
  explicit actions, and the operator takes them in the terminal UI (its `T`, `K`, `E` and `U`
  keys, [tui.md](tui.md)) or with the daemon's own verbs, never in a front end. The shipped
  front ends send no `trial`, `keep`, `unkeep` or `end` request at all; the layer pins hold
  them to it.
* **Edit a rules file or the overlay itself.** Rules go through `rule.add`, so the daemon
  validates the union of the files and journals every change with the caller's uid.
* **Write a rule nobody answered** - no automatic block, no learning of its own, no rule
  "because the daemon was down".
* **Decide anything about a connection**, inbound or outbound, or add a code path that can
  deny. The kernel decides; the daemon's heartbeat, the local network and the kill switch are
  the fail-safes and a front end keeps its hands off all three
  ([daemon.md](daemon.md#fail-safes)).
* **Retry a write on its own.** At most one `rule.add` per answer; the daemon has the last
  word on each one.
* **Parse the daemon's sentences.** `text` and `error` are for the operator's eyes.
* **Try to repair a daemon that is gone.** Show "daemon not running"; the kernel allows
  everything while the heartbeat is stale, and that is the design, not a fault to fix.

## The daemon has the last word

Every write is the daemon's decision and the front end only carries it: the daemon checks the
rule (the program is declared or named by an absolute path, `to` is an address, a prefix or a
name, a deny by name is refused, the union of the deployed file and the overlay stays valid),
authorises it by the connection's uid, journals it, and answers `reply` or `error`. The
front end shows that answer. A refusal writes nothing, changes nothing and is not an error of
the front end's to hide: print it. A front end cannot make the daemon accept anything - the
request travels as the calling user, and the daemon's checks are the same for every client.

The front end's own checks - the role guess, the local network, the answerable program - only
decide what to offer. When they and the daemon disagree, the daemon is right.

## The complete minimal example

[`scripts/frontend-example.sh`](../scripts/frontend-example.sh) is a whole front end in POSIX
`sh` with nothing but the `snitch` package: it shows the state, follows the events, applies
the policy above, asks one question and reads the answer - `b` sends the block rule, prints
what the daemon answered and exits; anything else is later, and the example keeps listening
for the next question. The answer is read from standard input, so it runs from a terminal
(the answer typed) or from a script (`printf 'b\n' | scripts/frontend-example.sh`), on one
code path. It exits 0 when the daemon accepted the rule, 1 when it refused it or the daemon
is gone, 2 on a usage error. A question about an `unknown` program without a path is shown
without an answer (policy item 4), and the example keeps listening.

Against the stand-in daemon `tools/fakedaemon`, driven with four events - one a rule decided,
two to a local destination (the second in its IPv4-mapped form; these two are lines the real
daemon never sends today, since the kernel allows a local destination before any rule and
turns the mapped form into its IPv4 form first - they prove the example's own check), then
the question - a run prints:

```text
state: daemon fake, mode monitor, trial none, kill switch clear, 13 rules, rules error: none
listening for events
event: curl to 1.1.1.1: allow-rule, not a question (a rule or a fail-safe decided)
event: curl to 192.168.1.1: a local destination never asks
event: curl to ::ffff:192.168.1.1: a local destination never asks
question: curl wants dns.google (8.8.4.4), tcp port 443 (allow-monitor)
answer (b blocks, anything else is later): b
daemon: rule added: curl to 8.8.4.4/32 tcp port 443 deny (applies within 5 s)
```

The package smoke runs exactly this with only the base installed (its group 15). The JSON
members are read as text with `sed`, which is the level a minimal example can honestly do; a
real front end uses a JSON parser and builds its requests with the API's types.

```sh
#!/bin/sh
# frontend-example.sh: the front-end guide's complete minimal front end (docs/frontends.md,
# desktop-split task 1.7, requirement 12.2). It needs nothing but the snitch package: the
# `snitch api` pass-through verb and POSIX tools. It shows the daemon's state, follows the
# event stream, turns the first event that is a question into one question, reads one answer
# (b blocks, anything else is later), sends the block rule and prints what the daemon
# answered; then it exits. A later answer keeps it listening for the next question. A
# question about a program nobody declared and without a path is shown without an answer:
# no rule can name it (the policy's item 4; the daemon would refuse).
#
# usage: frontend-example.sh [-api PATH]
#   The answer is read from standard input: the terminal when run by hand, or a line piped
#   in when a script or a test runs it (printf 'b\n' | scripts/frontend-example.sh). One code
#   path for both.
# exit: 0 the daemon accepted the rule; 1 it refused it, or the daemon is gone or closed the
#   stream; 2 a usage error; 130 interrupted.
#
# Fail-safe implications: none on the kernel's decisions. The example reads the daemon's API
# and sends one rule.add for the answer b and nothing else - never a mode, a trial or the
# kill switch - and shows the daemon's answer, whatever it is: the daemon has the last word.
# The JSON members are found as text with sed; a real front end uses a JSON parser.
set -u

usage() {
	echo "usage: frontend-example.sh [-api PATH]"
	echo "  shows the daemon's state, follows its events, answers one question (b blocks,"
	echo "  anything else is later); the answer is read from standard input"
}
die() { echo "frontend-example: $*" >&2; exit 1; }

sock=/run/snitch/api.sock
while [ $# -gt 0 ]; do
	case $1 in
	-api) [ $# -ge 2 ] || { usage >&2; exit 2; }; sock=$2; shift ;;
	-h|--help) usage; exit 0 ;;
	*) usage >&2; exit 2 ;;
	esac
	shift
done

# text <line> <member>: the string value of a JSON member, found as text; number the same
# for an integer. The daemon sends every line as one object and never pretty-prints, and
# the members read here occur once per line (a repeated name: the last one wins).
text() { printf '%s\n' "$1" | sed -n "s/.*\"$2\":\"\\([^\"]*\\)\".*/\\1/p"; }
number() { printf '%s\n' "$1" | sed -n "s/.*\"$2\":\\([0-9]*\\).*/\\1/p"; }

show_state() { # show_state <status reply>: the facts a front end shows first
	trial=$(text "$1" trial); [ -n "$trial" ] || trial=none
	case $1 in *'"kill":true'*) switchstate="set" ;; *) switchstate="clear" ;; esac
	rules=$(number "$(printf '%s\n' "$1" | sed -n 's/.*"rules":{\([^}]*\)}.*/\1/p')" rules)
	error=$(text "$1" rulesError); [ -n "$error" ] || error=none
	printf 'state: daemon %s, mode %s, trial %s, kill switch %s, %s rules, rules error: %s\n' \
		"$(text "$1" version)" "$(text "$1" mode)" "$trial" "$switchstate" "$rules" "$error"
}

# is_local <address>: the local network of fail-safe 2, read from the text (a real front end
# uses its IP library's prefix match): 10/8, 172.16/12, 192.168/16, 169.254/16, 127/8,
# fc00::/7, fe80::/10 and ::1. As ask.Local does, a zone (fe80::1%eth0) is ignored, and an
# IPv4-mapped IPv6 address is judged by its IPv4 form: the branch returns the recursion's
# answer, never the fall-through's.
is_local() {
	case $1 in *%*) set -- "${1%%\%*}" ;; esac
	case $1 in
	::ffff:*) is_local "${1#::ffff:}"; return $? ;;
	10.*|127.*|192.168.*|169.254.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
	fc*|fd*|fe[89ab]*|::1) return 0 ;;
	esac
	return 1
}

on_event() { # on_event <event>: the guide's policy in its order - verdict, destination, key
	program=$(text "$1" program); addr=$(text "$1" addr); verdict=$(text "$1" verdict)
	case $verdict in
	allow-monitor|deny-default) ;;
	*) echo "event: $program to $addr: $verdict, not a question (a rule or a fail-safe decided)"; return ;;
	esac
	case $addr in
	""|*[!0-9a-fA-F:.]*) echo "event: $program to '$addr': not an address, not a question"; return ;;
	esac
	if is_local "$addr"; then echo "event: $program to $addr: a local destination never asks"; return; fi
	who=$program; [ "$who" != unknown ] || who=$(text "$1" path)
	dest=$(text "$1" name); shown=$addr; [ -z "$dest" ] || shown="$dest ($addr)"
	key="$who|${dest:-$addr}|$(text "$1" protocol)|$(number "$1" port)"
	case "|$asked" in *"|$key|"*) echo "asked already: ${who:-$program} to $shown"; return ;; esac
	asked="$asked$key|"   # asked once per key while the example runs
	if [ -z "$who" ]; then   # policy item 4: an unknown program without a path - no rule can name it
		echo "question: an unknown program without a path wants $shown, $(text "$1" protocol) port $(number "$1" port): no rule can name it, no answer is offered"
		return
	fi
	ask "$1" "$who" "$shown"
}

ask() { # ask <event> <who> <destination>: the question, one answer, and on b the block rule
	printf 'question: %s wants %s, %s port %s (%s)\n' "$2" "$3" "$(text "$1" protocol)" \
		"$(number "$1" port)" "$(text "$1" verdict)"
	printf 'answer (b blocks, anything else is later): '
	IFS= read -r answer <&3 || answer=
	echo "$answer"
	[ "$answer" = b ] || { echo "later: nothing sent"; return 0; }
	reply=$(snitch api -api "$sock" "$(block_rule "$1")") || die "the rule did not reach the daemon"
	case $reply in
	*'"ok":true'*) echo "daemon: $(text "$reply" text)"; exit 0 ;;
	*) echo "daemon refused: $(text "$reply" error)"; exit 1 ;;
	esac
}

# block_rule <event>: the rule.add of a Block answer as ask.RuleFor builds it
# (internal/ask/rule.go): by address even when the event has a name (the API refuses a deny
# by name), the event's protocol and port, the program or - for an unknown program - the
# executable's path, and a note saying who wrote the rule and when. A real front end
# marshals the request with the API's types.
block_rule() {
	who="\"program\":\"$(text "$1" program)\""
	[ "$who" != '"program":"unknown"' ] || who="\"path\":\"$(text "$1" path)\""
	printf '{"type":"rule.add","id":3,%s,"to":"%s","proto":"%s","port":%s,"verdict":"deny","note":"frontend-example %s"}' \
		"$who" "$(text "$1" addr)" "$(text "$1" protocol)" "$(number "$1" port)" "$(date '+%Y-%m-%d %H:%M')"
}

# The connection: `snitch api` sends the two request lines, prints their replies and, with
# -follow, every pushed line until it is stopped. The stream arrives through a fifo so the
# loop below runs in this shell and the answer stays readable on fd 3 (the original standard
# input: the terminal, or the piped line).
STATUS='{"type":"status","id":1}'
SUBSCRIBE='{"type":"subscribe","id":2,"summary":false}'   # events and state lines; no summaries
exec 3<&0
dir=$(mktemp -d) || die "mktemp -d gave no private directory"
mkfifo "$dir/events" || die "mkfifo failed"
snitch api -api "$sock" -follow "$STATUS" "$SUBSCRIBE" >"$dir/events" 2>"$dir/api.err" &
follow=$!
trap 'trap - EXIT; kill "$follow" 2>/dev/null; rm -rf "$dir"' EXIT
trap 'exit 130' INT TERM   # a signal ends the example through the EXIT trap
asked=
while IFS= read -r line; do
	case $line in
	*'"type":"reply","id":1,'*) show_state "$line" ;;
	*'"type":"reply","id":2,'*) echo "listening for events" ;;
	*'"type":"error"'*) echo "the daemon refused a request: $(text "$line" error)"; exit 1 ;;
	*'"type":"event"'*) on_event "$line" ;;
	esac
done <"$dir/events"
# The stream ended before a rule was sent: the daemon is gone or closed the connection.
cat "$dir/api.err" >&2
wait "$follow"; rc=$?
[ "$rc" -eq 0 ] || die "the daemon's stream ended early (snitch api exited $rc)"
echo "the daemon closed the connection"
exit 1
```

## Stability of the documented facts

Everything this guide names keeps its name, its type and its meaning within a major version:
the five requests above with their fields; the `event` fields a question is built from
(`program`, `path`, `addr`, `name`, `port`, `protocol`, `verdict`); the `event` facts `trace`,
`traceCut`, `tunnel` and `tunnelVia`; the `state` line's fields; the `status` facts named under
[Read the state](#read-the-state); the row facts `origin`, `comm`, `trace`, `traceCut`, `tunnel`
and `tunnelVia`;
the operator file's rules; and the seven verdicts with which of them ask.

A new fact is always optional, and an absent fact means an older daemon: treat it as not
reported, as a front end already does with `hook`, `dns` and `counters`. When the API gains or
changes a fact a front end depends on, the release notes say so and this guide says so in the
same release - and `cmd/snitch/guide_test.go` holds the guide to the code: a request type the
layer pins grant a shipped front-end package must be described here, under
[Requests a front end sends](#requests-a-front-end-sends), before that change can land.
Where this guide and [`examples/api.md`](../examples/api.md) differ, the reference is the wire
and this guide is wrong: please report it.
