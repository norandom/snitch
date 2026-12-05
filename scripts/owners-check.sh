#!/usr/bin/env bash
# owners-check: the owners step of scripts/root-checks.sh on the dev VM (desktop-split Req 5.3,
# 5.4, 11.7; design "Naming a socket nobody saw connect"), run as the desktop user like
# api-check.sh. Nothing here needs root, and the script refuses to run as root.
#
# What it proves: that the daemon names the programs behind bytes no connect hook saw. Four
# phases, each its own process, the state in a directory the root script makes with mktemp:
#   setup    before the daemon starts: a listener on a loopback TCP port (python3) and an
#            earlier client (bash) that connects to it at once and keeps sending a line a
#            second. The listener answers the first line of every connection with 4 KiB and
#            holds every accepted socket open until stop ends it. setup returns once the earlier
#            client's line is answered: that socket, and its exchange, exist before the daemon
#            does, so no hook ever sees it connect and no byte of that exchange is counted.
#   assert   once the API socket exists: first that the earlier client still runs and its
#            connection is established at both ends, then a second client connects, the listener
#            answers it with 4 KiB, the client reads that and holds the connection. Then the API
#            is read (status and snapshot only; a malformed reply fails the step at once) until
#            the owner lookups have booked that answer inbound and named the earlier socket,
#            within -t seconds, and every check prints PASS or FAIL with its evidence. An
#            unavailable iterator does not end the read: it goes on until owner_miss rises (two
#            lookups ran over a parked cookie) or the bound passes, and a failed O1 prints what
#            was parked. L1 prints the second client's own row (python3 -> 127.0.0.1:port) with
#            its bytesSent, the evidence whether loopback egress is counted on this host.
#   stop     ends the processes and removes what was written in the directory; called again,
#            it is a no-op.
#   selftest replays the saved replies of scripts/owners-check-fixtures through the same
#            checks: exit 0 when every case gives the verdict its line in `cases` names.
#
# Why these sockets need the iterator: nothing hooks accept(), and a socket connected before the
# daemon started never passes a connect hook again. The byte counter counts their egress bytes
# on a cookie no event claimed; the daemon parks them and, while something is parked, walks the
# socket-owner iterator every 10 s (the first lookups of the daemon run are this run's: the
# first real load of the kernel object, so a load failure is read here, as the reason in the
# status's counters.owners). The host's socket table tells the two apart: an established socket
# on a port something listens on is the listener's accepted socket (origin inbound), any other
# is earlier. The earlier client's accepted socket only acknowledges, so its bytes land in the
# listener's inbound row as well: the check asks for the 4 KiB answer, which only the second
# exchange books. The listener keeps every accepted socket open until stop and reads each one
# until its peer closes; the second client holds its connection on purpose: a closed accepted
# socket leaves the established set, so it would be labelled earlier, or be found by nobody
# (unresolved after two lookups). The earlier row proves nothing once the earlier client is
# gone, so assert checks, before the second client connects and again after the API read, that
# the client still runs and that its connection is established at both ends (through /proc).
# The poll bound of 30 s covers a sweep (2 s) and two lookups (every 10 s while something is
# parked) and leaves the 75 s run its own end.
#
# Fail-safe implications. Monitor mode only: the root script starts the daemon with -mode
# monitor, this script never sends a write request (no rule, mode, trial or kill switch) and
# nothing here runs in enforce. Loopback only (127.0.0.1): no packet leaves the host. The
# listener and the clients exchange a fixed payload and decide nothing. Every phase ends the
# processes it started on exit and on failure; a SIGTERM or a SIGINT to the phase ends it at
# once (exit 143 or 130), and the root script's trap calls `stop` as well: nothing stays
# behind under /tmp.
#
# The phases are separate processes on purpose, so a later task can run a workload between
# setup and assert (3.4's loop of short-lived clients) without this file changing.
#
# usage: scripts/owners-check.sh <phase> [options]
#   run as the desktop user, never as root (exit 2)
#   setup    -d <dir>               before the daemon starts: the listener and the earlier client
#   assert   -d <dir> -s <socket>   after the API socket exists: the second client, the API
#            [-t <seconds>]         read and the checks (the poll bound, default 30)
#   stop     -d <dir>               end the processes, remove what was written in <dir>
#   selftest [fixtures-dir]         the saved replies through the checks (default: the
#                                   owners-check-fixtures directory beside this script)
#   -h                           this text
# exit 0 the phase passed, 1 a check failed (setup: the listener or the earlier client could
# not start), 2 usage or root
set -euo pipefail

usage() {
  cat <<'U'
usage: scripts/owners-check.sh <phase> [options]
  run as the desktop user, never as root (exit 2)
  setup    -d <dir>               before the daemon starts: the listener and the earlier client
  assert   -d <dir> -s <socket>   after the API socket exists: the second client, the API
           [-t <seconds>]         read and the checks (the poll bound, default 30)
  stop     -d <dir>               end the processes, remove what was written in <dir>
  selftest [fixtures-dir]         the saved replies through the checks (default: the
                                  owners-check-fixtures directory beside this script)
  -h                           this text
exit 0 the phase passed, 1 a check failed, 2 usage or root
U
}

phase="" dir="" sock="" bound=30 fixtures=""
while [ $# -gt 0 ]; do
  case $1 in
    setup|assert|stop|selftest) [ -z "$phase" ] || { echo "one phase per run" >&2; exit 2; }; phase=$1 ;;
    -d) [ $# -ge 2 ] || { echo "-d needs a directory" >&2; exit 2; }; dir=$2; shift ;;
    -s) [ $# -ge 2 ] || { echo "-s needs a socket path" >&2; exit 2; }; sock=$2; shift ;;
    -t) [ $# -ge 2 ] || { echo "-t needs seconds" >&2; exit 2; }; bound=$2; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "unknown option $1" >&2; usage >&2; exit 2 ;;
    *) [ -z "$fixtures" ] || { echo "one fixtures directory per run" >&2; exit 2; }; fixtures=$1 ;;
  esac
  shift
done
case "$phase" in
  setup|stop) [ -n "$dir" ] || { echo "$phase needs -d <dir>" >&2; usage >&2; exit 2; } ;;
  assert) { [ -n "$dir" ] && [ -n "$sock" ]; } || { echo "assert needs -d <dir> and -s <socket>" >&2; usage >&2; exit 2; } ;;
  selftest) ;;
  *) echo "name a phase" >&2; usage >&2; exit 2 ;;
esac
{ [[ "$bound" =~ ^[0-9]+$ ]] && [ "$bound" -ge 1 ]; } || { echo "-t wants a number of seconds" >&2; exit 2; }
[ "$(id -u)" -ne 0 ] || { echo "run as the desktop user, not root: the checks read the API as a plain user" >&2; exit 2; }

me=$(id -un)
listener_exe="" earlier_exe=""
if [ "$phase" != stop ]; then   # stop needs no tool: it ends pids and removes files
  for tool in python3 bash realpath; do
    command -v "$tool" >/dev/null 2>&1 || { echo "$tool is needed" >&2; exit 2; }
  done
  # what /proc/<pid>/exe names the two processes by: the daemon's path for them
  listener_exe=$(realpath "$(command -v python3)")
  earlier_exe=$(realpath "$(command -v bash)")
fi
case "$phase" in
  setup|assert) { [ -d "$dir" ] && [ -w "$dir" ]; } || { echo "-d: $dir is not a directory this user can write" >&2; exit 2; } ;;
esac

failed=0
keep=0        # setup leaves its processes and the directory for assert; nothing else does
poll_pid=0    # the poll of assert while it runs: cleanup ends it when a signal ends the phase
stopped=""    # what stop_all ended, for its one line
selftmp=""    # the selftest's scratch directory

note() { echo "        $*"; }
step() { # step <name> <command...>: prints PASS/FAIL, counts failures
  local name=$1; shift
  if "$@"; then echo "  PASS  $name"; else echo "  FAIL  $name"; failed=$((failed + 1)); fi
}
now_ms() { date +%s%3N; }
wait_for() { # wait_for <seconds> <interval> <command...>: polls until the command succeeds
  local deadline interval=$2
  deadline=$(( $(now_ms) + $1 * 1000 )); shift 2
  until "$@"; do
    [ "$(now_ms)" -ge "$deadline" ] && return 1
    sleep "$interval"
  done
}
alive() { # alive <pid> <executable>: the process exists and still runs that executable
  kill -0 "$1" 2>/dev/null && [ "$(readlink "/proc/$1/exe" 2>/dev/null || true)" = "$2" ]
}

# -- the python3 part: the listener, the second client, the API client and the checks
#    serve                      the listener: its port on the first line, one line per connection
#    hold <port>                the second client: reads the payload, then holds the connection
#    poll <socket> <dir> <s> <listener> <earlier>   status and snapshot until both rows of the
#                                               run are there (the replies saved in dir)
#    get <file> <dotted.path>   one value of a saved reply
#    link <pid> <port> <local|remote>   the established sockets of the pid on that side of the
#                                               port ("inode local->remote" each); exit 1 without
#    check <dir> <listener> <earlier> [port]   the checks over the saved replies (port: the second
#                                               client's row, L1); exit: how many failed
py=$(cat <<'PY'
import json, os, socket, sys, threading, time

PAYLOAD = b"o" * 4096   # what the listener answers: a few KiB, no newline
SECOND_LINE = b"owners-check second\n"   # the second client's one line to the listener
UNKNOWN = "unknown"
OWNER_ORIGINS = ("inbound", "earlier")


def say(text):
    print(text, flush=True)


held = []   # every accepted socket: serve keeps each one open until this process ends


def serve():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    say("port %d" % srv.getsockname()[1])
    while True:
        conn, peer = srv.accept()
        say("accept %s:%d" % peer)
        held.append(conn)   # the daemon binds an accepted socket only while it is established
        threading.Thread(target=answer, args=(conn,), daemon=True).start()


def answer(conn):
    # The first line of a connection gets the payload, once: after the daemon started only the
    # second client's exchange puts answer bytes on a socket (the earlier client's happened in
    # setup, before the daemon). Whatever the peer sends after that is read and dropped until it
    # closes, so from our side the socket is open as long as this process runs.
    try:
        conn.settimeout(10)
        if conn.recv(1024):
            conn.sendall(PAYLOAD)
            say("answered")
    except OSError as e:
        say("answer: %s" % e)
    try:
        conn.settimeout(None)
        while conn.recv(4096):
            pass   # returns b"" at the peer's close: the socket then stays in held, unused
    except OSError as e:
        say("answer: %s" % e)


def hold(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(SECOND_LINE)
    got = 0
    while got < len(PAYLOAD):
        chunk = s.recv(65536)
        if not chunk:
            break
        got += len(chunk)
    say("read %d of %d" % (got, len(PAYLOAD)))
    s.settimeout(None)
    s.recv(1)   # holds the connection until stop ends this process


class Malformed(RuntimeError):
    # A reply the daemon must never give: reported as such, never retried and never crashed on.
    pass


def call(path, req):
    # One connection, one request line, the reply line with the request's id (api.md's shapes).
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    try:
        s.connect(path)
    except OSError as e:
        raise RuntimeError("connect %s: %s" % (path, e))
    s.sendall((json.dumps(req) + "\n").encode())
    with s.makefile("rb") as lines:
        for raw in lines:
            try:
                obj = json.loads(raw)
            except ValueError:
                raise Malformed("not JSON: %s" % raw[:200])
            if not isinstance(obj, dict):
                raise Malformed("not a JSON object: %s" % raw[:200])
            if obj.get("id") == req["id"]:
                return obj
    raise RuntimeError("connection closed without a reply")


ENTRY_LEAVES = {"addr": str, "bytesSent": int, "comm": str, "origin": str, "path": str, "port": int, "program": str, "protocol": str}
OWNER_LEAVES = {"bound": int, "runs": int}


def typed(obj, key, label, want):
    # The leaf obj[key], named by label in the report, when it is present: None when it is absent
    # or of the wanted type (an integer is also non-negative), else the problem as text.
    if not isinstance(obj, dict) or key not in obj:
        return None
    value = obj[key]
    if isinstance(value, want) and not isinstance(value, bool) and (want is not int or value >= 0):
        return None
    return "%s is %s, not %s" % (label, json.dumps(value)[:80], "a non-negative integer" if want is int else "a string")


def shape(status, snap):
    # What the two replies must be to be read (examples/api.md): ok objects, a status object,
    # entries a list of objects, and the leaves the checks read typed as the daemon sends them
    # (a wrong type would otherwise surface as a Python error, not as the step's verdict). The
    # problems as text (five at most), else None.
    for name, obj in (("the status reply", status), ("the snapshot reply", snap)):
        if not isinstance(obj, dict):
            return "%s is not a JSON object but %s" % (name, json.dumps(obj)[:120])
        if obj.get("ok") is not True:
            return "%s is not an ok reply: %s" % (name, json.dumps(obj)[:200])
    if not isinstance(status.get("status"), dict):
        return "the status reply carries no status object: %s" % json.dumps(status)[:200]
    entries = snap.get("entries")
    if entries is not None and (not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries)):
        return "the snapshot reply's entries are not a list of objects: %s" % json.dumps(snap)[:200]
    problems = []
    counters = walk(status, "status.counters.owners.counters")
    if counters is not None and not isinstance(counters, dict):
        return "status.counters.owners.counters is not an object but %s" % json.dumps(counters)[:120]
    for key, want in sorted(OWNER_LEAVES.items()):
        problems.append(typed(counters, key, "status.counters.owners.counters." + key, want))
    for i, entry in enumerate(entries or []):
        for key, want in sorted(ENTRY_LEAVES.items()):
            problems.append(typed(entry, key, "entries[%d].%s" % (i, key), want))
    problems = [p for p in problems if p is not None]
    if problems:
        return "; ".join(problems[:5]) + ("; and %d more" % (len(problems) - 5) if len(problems) > 5 else "")
    return None


def sockets_of(pid):
    # The socket inodes a process holds open: /proc/<pid>/fd/* reads "socket:[inode]".
    inodes = set()
    base = "/proc/%d/fd" % pid
    try:
        for fd in os.listdir(base):
            target = os.readlink("%s/%s" % (base, fd))
            if target.startswith("socket:["):
                inodes.add(target[8:-1])
    except OSError:
        pass
    return inodes


def established(pid, port, side):
    # The established TCP sockets a process holds (state 01 of /proc/net/tcp) whose local
    # (side "local") or remote (side "remote") port is port, one "inode local->remote" each.
    found = []
    mine = sockets_of(pid)
    try:
        with open("/proc/net/tcp", encoding="utf-8") as f:
            table = f.read().splitlines()[1:]
    except OSError:
        return found
    for line in table:
        col = line.split()
        if len(col) < 10 or col[3] != "01" or col[9] not in mine:
            continue
        lport = int(col[1].rsplit(":", 1)[1], 16)
        rport = int(col[2].rsplit(":", 1)[1], 16)
        if (lport if side == "local" else rport) == port:
            found.append("%s %d->%d" % (col[9], lport, rport))
    return found


def walk(obj, path):
    for key in path.split("."):
        obj = obj.get(key) if isinstance(obj, dict) else None
    return obj


def rows(entries, origin):
    return [e for e in entries if e.get("origin") == origin]


def lookup_runs(owners):
    counts = (owners.get("counters") or {}) if isinstance(owners, dict) else {}
    return (counts.get("runs") or 0) if isinstance(counts, dict) else 0


def save(directory, status, snap):
    for name, obj in (("status", status), ("snapshot", snap)):
        with open("%s/%s.json" % (directory, name), "w", encoding="utf-8") as f:
            f.write(json.dumps(obj) + "\n")


def ready(owners, entries, listener, earlier):
    # The two rows of this run: the listener's inbound row holding the answer it gave the second
    # client (the earlier client's accepted socket only acknowledges, so its bytes land in the
    # same row: the answer is what tells the second exchange apart), and the earlier client's.
    if lookup_runs(owners) < 1:
        return False
    mine = [e for e in rows(entries, "inbound") if e.get("path") == listener and (e.get("bytesSent") or 0) >= len(PAYLOAD)]
    theirs = [e for e in rows(entries, "earlier") if e.get("path") == earlier and (e.get("bytesSent") or 0) > 0]
    return bool(mine and theirs)


def owner_miss(status):
    miss = walk(status, "status.counters.egress.counters.owner_miss")
    return miss if isinstance(miss, int) and not isinstance(miss, bool) else 0


def poll(path, directory, bound, listener, earlier):
    # status and snapshot about once a second until the owner lookups named both sockets of this
    # run, the lookups turn out unable to name anything or the bound passes; the last replies go
    # to the directory. Exit 0 ready, 1 the bound passed, 2 the owner lookups cannot name
    # anything on this daemon, 3 the API stopped answering, 4 a malformed reply.
    # An unavailable iterator does not end the read at once: the lookups still run while
    # cookies are parked, and the second one that misses a cookie books it to the unresolved
    # row and counts it in owner_miss. The read goes on until owner_miss is above zero (two
    # lookups ran over a parked cookie) or the bound passes, so the saved replies show whether
    # any cookie was parked at all. The status serves no lookup count for an unavailable
    # iterator, so owner_miss is the one sign that two lookups ran.
    deadline = time.monotonic() + bound
    failures = 0
    while True:
        try:
            status = call(path, {"type": "status", "id": 1})
            snap = call(path, {"type": "snapshot", "id": 2, "window": "15m"})
            problem = shape(status, snap)
            if problem:
                raise Malformed(problem)
            failures = 0
        except Malformed as e:
            print("api: malformed reply: %s" % e, file=sys.stderr)
            return 4
        except (OSError, ValueError, RuntimeError) as e:
            failures += 1
            print("api: %s" % e, file=sys.stderr)
            if failures >= 3:
                return 3
        else:
            save(directory, status, snap)
            owners = walk(status, "status.counters.owners")
            if walk(status, "status.counting") is False:
                return 2   # no lookup runs on this daemon at all: O1 says why
            if isinstance(owners, dict) and owners.get("available") is False:
                if owner_miss(status) > 0 or time.monotonic() >= deadline:
                    return 2   # nothing will be named; O1 says why, O1's notes what was parked
                time.sleep(1)
                continue
            if ready(owners, snap.get("entries") or [], listener, earlier):
                return 0
            if time.monotonic() >= deadline:
                return 1
        time.sleep(1)


def describe(entries):
    return "; ".join("%s %s %s bytesSent %s" % (e.get("origin") or "event row", e.get("program"), e.get("path") or "(no path)", e.get("bytesSent")) for e in entries) or "none"


def destination(e):
    return "addr %r, port %s, protocol %r" % (e.get("addr", ""), e.get("port", 0), e.get("protocol", ""))


def second_row(entries, listener, port):
    # The second client's own row (an event row: it connected after the daemon started): program
    # python3 by its path, destination 127.0.0.1:port. Printed, not asserted: its bytesSent is the
    # evidence whether the byte counter (count_egress) counts loopback egress on this host. The
    # client sent one line (SECOND_LINE) on that connection; above zero means loopback egress is
    # counted, zero means it is not, and the inbound and earlier rows then cannot get bytes.
    if port is None:
        print("  info  L1 the second client's own row: no port given (a replay): not read")
        return
    own = [e for e in entries if e.get("path") == listener and e.get("addr") == "127.0.0.1"
           and e.get("port") == port and not e.get("origin")]
    if not own:
        print("  info  L1 the second client's own row (python3 -> 127.0.0.1:%d): none in the snapshot; %s rows of %s: %s"
              % (port, len([e for e in entries if e.get("path") == listener]), listener, describe([e for e in entries if e.get("path") == listener])))
        return
    sent = own[0].get("bytesSent") or 0
    print("  info  L1 the second client's own row (program %s, python3 -> 127.0.0.1:%d %s): bytesSent %s of the %d-byte line it sent: %s"
          % (own[0].get("program"), port, own[0].get("protocol", ""), sent, len(SECOND_LINE),
             "loopback egress IS counted here" if sent > 0 else "loopback egress is NOT counted here"))


def check(directory, listener, earlier, port=None):
    # The checks over the two saved replies. Each prints PASS or FAIL with its evidence; the exit
    # status is how many failed. A reply of the wrong shape is one FAIL and nothing else. O1 to
    # O3 are the facts of this run, O4 and O5 read the two rows of this run (skipped when neither
    # exists), O6 and O7 hold for the whole table.
    try:
        with open(directory + "/status.json", encoding="utf-8") as f:
            status = json.load(f)
        with open(directory + "/snapshot.json", encoding="utf-8") as f:
            snap = json.load(f)
    except (OSError, ValueError) as e:
        print("  FAIL  O0 the saved replies are shaped as the API promises: not two JSON files: %s" % e)
        return 1
    problem = shape(status, snap)
    if problem:
        print("  FAIL  O0 the saved replies are shaped as the API promises: %s" % problem)
        return 1
    entries = snap.get("entries") or []
    failed = []

    def verdict(ok, name, evidence):
        print("  %s  %s: %s" % ("PASS" if ok else "FAIL", name, evidence))
        if not ok:
            failed.append(name)

    def named_row(want, origin, name):
        found = [e for e in rows(entries, origin) if e.get("path") == want]
        if found:
            verdict(True, name, "path %s, program %s, bytesSent %s" % (want, found[0].get("program"), found[0].get("bytesSent")))
        else:
            verdict(False, name, "no %s row with the path %s; %s rows seen: %s" % (origin, want, origin, describe(rows(entries, origin))))
        return found

    owners = walk(status, "status.counters.owners")
    o1_failed = len(failed)
    if not isinstance(owners, dict):
        verdict(False, "O1 owners iterator loaded", "counters.owners is absent from the status (counting %s): a daemon without the owner lookups" % json.dumps(walk(status, "status.counting")))
    elif owners.get("available") is not True:
        verdict(False, "O1 owners iterator loaded", "unavailable, the daemon's reason in full: %s" % owners.get("reason"))
    elif lookup_runs(owners) < 1:
        counts = owners.get("counters") or {}
        verdict(False, "O1 owners iterator loaded", "loaded, but no lookup ran (runs %s, bound %s): nothing was parked, or the job does not tick" % (counts.get("runs"), counts.get("bound")))
    else:
        counts = owners.get("counters") or {}
        verdict(True, "O1 owners iterator loaded", "runs %s, bound %s cookies" % (counts.get("runs"), counts.get("bound", 0)))
    if len(failed) > o1_failed:
        # Whether anything was parked: a cookie two lookups missed is counted in owner_miss and
        # its bytes are in the unresolved row (poll read on until one was, or its bound passed).
        unresolved = rows(entries, "unresolved")
        print("        parked: owner_miss %s; unresolved rows: %s%s" % (owner_miss(status), describe(unresolved),
              "" if owner_miss(status) > 0 else " (no cookie was booked: none was parked, or fewer than two lookups ran within the read)"))
    second_row(entries, listener, port)

    mine = named_row(listener, "inbound", "O2 the accepted socket is named, origin inbound")
    theirs = named_row(earlier, "earlier", "O3 the earlier socket is named, origin earlier")
    both = mine + theirs
    if not both:
        print("  skip  O4, O5: no row of this run to read (O2 and O3 say why)")
    else:
        placed = [e for e in both if e.get("addr") or e.get("port") or e.get("protocol")]
        verdict(not placed, "O4 the two rows have no destination", "; ".join("%s: %s" % (e.get("origin"), destination(e)) for e in both) if not placed else "a row with a destination: " + describe(placed))
        empty = [e for e in both if (e.get("bytesSent") or 0) <= 0]
        short = [e for e in mine if (e.get("bytesSent") or 0) < len(PAYLOAD)]
        bytes_line = "bytesSent %s" % ", ".join("%s %s" % (e.get("origin"), e.get("bytesSent")) for e in both)
        if empty:
            verdict(False, "O5 the two rows carry bytes: inbound at least the %d-byte answer, earlier more than zero" % len(PAYLOAD), "a row without bytes: " + describe(empty))
        elif short:
            verdict(False, "O5 the two rows carry bytes: inbound at least the %d-byte answer, earlier more than zero" % len(PAYLOAD), "the inbound row holds less than the answer: " + bytes_line)
        else:
            verdict(True, "O5 the two rows carry bytes: inbound at least the %d-byte answer, earlier more than zero" % len(PAYLOAD), bytes_line)

    miss = walk(status, "status.counters.egress.counters.owner_miss")
    if isinstance(miss, int) and not isinstance(miss, bool) and miss >= 0:
        verdict(True, "O6 owner_miss is served", "%s (printed, not asserted: other sockets on the host may be unbindable)" % miss)
    else:
        verdict(False, "O6 owner_miss is served", "counters.egress.counters.owner_miss is not a non-negative integer: %s" % (json.dumps(miss) if miss is not None else "absent"))

    # A row with no path is shown as unidentified only when it is program unknown and no owner
    # was bound to it (internal/ask's Label); a configured program without its path is not.
    pathless = [e for e in entries if e.get("path", "") == ""]
    named = [e for e in pathless if e.get("program") != UNKNOWN or e.get("origin") in OWNER_ORIGINS]
    comms = sorted({e.get("comm") for e in pathless if e.get("comm")})
    if named:
        shown = sorted({"%s (%s)" % (e.get("program"), e.get("origin") or "event row") for e in named})
        verdict(False, "O7 every path-less row is an unidentified row", "%d of %d path-less rows are named without a path: %s" % (len(named), len(pathless), ", ".join(shown)))
    else:
        verdict(True, "O7 every path-less row is an unidentified row", "%d path-less row%s, all program unknown with no owner origin; comm: %s" % (len(pathless), "" if len(pathless) == 1 else "s", ", ".join(comms) or "none sent"))

    return len(failed)   # how many checks failed; the shell adds it to its count


mode, args = sys.argv[1], sys.argv[2:]
if mode == "serve":
    serve()
elif mode == "hold":
    hold(int(args[0]))
elif mode == "poll":
    sys.exit(poll(args[0], args[1], float(args[2]), args[3], args[4]))
elif mode == "get":
    value = walk(json.load(open(args[0], encoding="utf-8")), args[1])
    print(value if isinstance(value, str) else json.dumps(value))
elif mode == "link":
    found = established(int(args[0]), int(args[1]), args[2])
    for line in found:
        print(line)
    sys.exit(0 if found else 1)
elif mode == "check":
    sys.exit(check(args[0], args[1], args[2], int(args[3]) if len(args) > 3 and args[3] else None))
PY
)
pyrun() { python3 -I -c "$py" "$@"; }

# -- the processes: started in the background with their log in the state directory, so none
#    holds a pipe of the caller (sudo would wait for it); pids and executables go to files for stop
start() { # start <name> <executable> <command...>
  local name=$1 exe=$2; shift 2
  "$@" >"$dir/$name.log" 2>&1 </dev/null &
  echo "$!" >"$dir/$name.pid"
  echo "$exe" >"$dir/$name.exe"
}
pid_of() { cat "$dir/$1.pid" 2>/dev/null || true; }

stop_all() { # ends the processes the run started and removes what was written in the directory
  local name pid exe n
  [ -n "$dir" ] && [ -d "$dir" ] || return 0
  for name in earlier second listener; do   # the clients before the listener they talk to: a client whose peer is gone ends by itself, and then is not counted as stopped
    [ -s "$dir/$name.pid" ] || continue
    pid=$(pid_of "$name"); exe=$(cat "$dir/$name.exe" 2>/dev/null || true)
    if [ -n "$pid" ] && alive "$pid" "$exe"; then
      kill "$pid" 2>/dev/null || true
      n=0; while alive "$pid" "$exe" && [ "$n" -lt 30 ]; do sleep 0.1; n=$((n + 1)); done
      if alive "$pid" "$exe"; then kill -9 "$pid" 2>/dev/null || true; note "$name (pid $pid) did not end on SIGTERM: SIGKILL sent"; fi
      wait "$pid" 2>/dev/null || true
      stopped="$stopped $name:$pid"
    fi
    rm -f "$dir/$name.pid" "$dir/$name.exe" "$dir/$name.log"
  done
  rm -f "$dir/port" "$dir/status.json" "$dir/snapshot.json"
  rmdir "$dir" 2>/dev/null || note "left behind in $dir: $(find "$dir" -mindepth 1 -printf '%f ')"
}

cleanup() {
  set +e
  if [ "$poll_pid" -ne 0 ]; then kill "$poll_pid" 2>/dev/null; wait "$poll_pid" 2>/dev/null; fi
  [ "$keep" -eq 1 ] || stop_all
  [ -z "$selftmp" ] || rm -rf "$selftmp"
  [ -z "$stopped" ] || echo "owners-check: stopped$stopped; the state directory is gone"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

earlier_holds() { # the earlier client still runs, and its connection is established at both ends
  local pid port client="" server=""
  pid=$(pid_of earlier); port=$(cat "$dir/port" 2>/dev/null) || port=""
  if [ -z "$pid" ] || ! alive "$pid" "$earlier_exe"; then
    note "the earlier client (pid ${pid:-unknown}) no longer runs ${earlier_exe}: $(tail -c 200 "$dir/earlier.log" 2>/dev/null)"
    return 1
  fi
  client=$(pyrun link "$pid" "$port" remote) || client=""
  server=$(pyrun link "$(pid_of listener)" "$port" local) || server=""
  note "earlier client pid $pid alive; its socket ${client:-not established}, the listener's end ${server:-not established} (inode, local->remote port)"
  [ -n "$client" ] && [ -n "$server" ]
}

phase_setup() { # the listener, then the client that connects before the daemon exists
  local port earlier_src
  start listener "$listener_exe" python3 -I -c "$py" serve
  wait_for 5 0.1 grep -q '^port [0-9]' "$dir/listener.log" 2>/dev/null || { note "listener: $(tail -c 300 "$dir/listener.log" 2>/dev/null)"; return 1; }
  port=$(sed -n 's/^port \([0-9]\{1,\}\)$/\1/p' "$dir/listener.log")
  echo "$port" >"$dir/port"
  # bash's /dev/tcp opens the socket in the bash process itself, so the kernel names bash as
  # its owner; read -t 1 is the one-second pause without a child process that stop would miss
  earlier_src='exec 3<>/dev/tcp/127.0.0.1/'"$port"' || exit 3
echo connected
while printf "owners-check: a line a second from a socket older than the daemon\n" >&3; do read -t 1 -u 3 _ || :; done'
  start earlier "$earlier_exe" bash -c "$earlier_src"
  wait_for 5 0.1 grep -qx connected "$dir/earlier.log" 2>/dev/null || { note "earlier client (bash /dev/tcp): $(tail -c 300 "$dir/earlier.log" 2>/dev/null)"; return 1; }
  # the listener's answer to the earlier client's first line: its exchange is over before this
  # returns, so nothing of it is left for the daemon to count
  wait_for 5 0.1 grep -qx answered "$dir/listener.log" 2>/dev/null || { note "listener: $(tail -c 300 "$dir/listener.log" 2>/dev/null)"; return 1; }
  echo "owners-check: listener python3 ($listener_exe) pid $(pid_of listener) on 127.0.0.1:$port; earlier client bash ($earlier_exe) pid $(pid_of earlier), its connection opened and answered before the daemon started"
}

second_client() { # connects after the daemon started, reads the payload, holds the connection
  local port line got want
  port=$(cat "$dir/port" 2>/dev/null) || { note "no listener port in $dir: run setup first"; return 1; }
  start second "$listener_exe" python3 -I -c "$py" hold "$port"
  wait_for 5 0.1 grep -q '^read ' "$dir/second.log" 2>/dev/null || { note "second client: $(tail -c 300 "$dir/second.log" 2>/dev/null)"; return 1; }
  line=$(sed -n 's/^read \([0-9]\{1,\}\) of \([0-9]\{1,\}\)$/\1 \2/p' "$dir/second.log")
  got=${line%% *}; want=${line##* }
  note "the listener answered: $got of $want bytes read; the connection stays open until stop"
  [ -n "$line" ] && [ "$got" = "$want" ]
}

read_api() { # the poll in the background and wait: a trapped signal ends the wait, cleanup the poll
  local rc=0 tenths status
  tenths=$(now_ms)
  python3 -I -c "$py" poll "$sock" "$dir" "$bound" "$listener_exe" "$earlier_exe" & poll_pid=$!
  wait "$poll_pid" || rc=$?
  poll_pid=0
  tenths=$(( ($(now_ms) - tenths) / 100 ))
  case $rc in
    0) echo "  PASS  A2 API: the listener's answer booked inbound and the earlier socket named, after $((tenths / 10)).$((tenths % 10)) s" ;;
    1) echo "  FAIL  A2 API: not both rows of this run (the inbound one with the answer, the earlier client's) within $bound s; the checks read the last replies"; failed=$((failed + 1)) ;;
    2) echo "  FAIL  A2 API: the owner lookups of this daemon cannot name anything (read for $((tenths / 10)).$((tenths % 10)) s: until owner_miss rose or the bound); O1 says why"; failed=$((failed + 1)) ;;
    4) echo "  FAIL  A2 API: a malformed reply (the api: line above quotes it); nothing is asserted on it"; failed=$((failed + 1)); return 1 ;;
    *) echo "  FAIL  A2 API: $sock stopped answering three times (the daemon ended?)"; failed=$((failed + 1)); return 1 ;;
  esac
  status=$dir/status.json
  note "daemon pid $(pyrun get "$status" status.pid), mode $(pyrun get "$status" status.mode), counting $(pyrun get "$status" status.counting); egress decisions $(pyrun get "$status" status.counters.egress.counters.decisions)"
}

phase_assert() { # the earlier client still there, the second client, the API read, the checks
  echo "== owners-check as $me through $sock"
  echo "   listener python3 ($listener_exe) pid $(pid_of listener); earlier client bash ($earlier_exe) pid $(pid_of earlier)"
  step "A0 earlier client: still running, its connection established at both ends, before the second client connects" earlier_holds
  [ "$failed" -eq 0 ] || return 1   # an earlier row proves nothing once that socket is gone
  step "A1 second client: connected after the daemon started, the payload read, the connection held" second_client
  [ "$failed" -eq 0 ] || return 1   # without the second connection O2 has nothing to find
  read_api || return 1
  step "A3 earlier client: still running, its connection still established after the API read" earlier_holds
  python3 -I -c "$py" check "$dir" "$listener_exe" "$earlier_exe" "$(cat "$dir/port" 2>/dev/null || true)" || failed=$((failed + $?))
  echo "owners-check: $failed failed checks"
  [ "$failed" -eq 0 ]
}

phase_selftest() { # every case of the fixtures' cases file through the checks, against its verdict
  local name want status snapshot listener earlier port rc bad=0 n=0 out
  echo "== owners-check selftest: the saved replies of $fixtures through the checks"
  selftmp=$(mktemp -d)
  while read -r name want status snapshot listener earlier port; do
    case $name in ''|'#'*) continue ;; esac
    n=$((n + 1))
    cp "$fixtures/$status" "$selftmp/status.json"; cp "$fixtures/$snapshot" "$selftmp/snapshot.json"
    out=$(pyrun check "$selftmp" "$listener" "$earlier" "${port:-}" 2>&1) && rc=0 || rc=$?
    if printf '%s\n' "$out" | grep -q 'Traceback' || ! printf '%s\n' "$out" | grep -q '^  \(PASS\|FAIL\)  '; then
      echo "  BAD   $name: the checks crashed instead of giving a verdict"; bad=$((bad + 1))
    elif { [ "$rc" -eq 0 ] && [ "$want" = pass ]; } || { [ "$rc" -ge 1 ] && [ "$want" = fail ]; }; then
      echo "  ok    $name: expected $want, the checks say $want ($rc failed)"
    else
      echo "  BAD   $name: expected $want, the checks exited $rc"; bad=$((bad + 1))
    fi
    printf '%s\n' "$out" | sed 's/^/        /'
  done <"$fixtures/cases"
  echo "selftest: $n cases, $bad not as expected"
  [ "$bad" -eq 0 ]
}

case "$phase" in
  setup)
    if phase_setup; then keep=1; exit 0; fi
    echo "owners-check: setup FAIL (nothing is left running)"; exit 1 ;;
  assert)
    phase_assert && exit 0
    echo "owners-check: FAIL"; exit 1 ;;
  stop)
    # the backstop of root-checks.sh's restore: it runs whole whatever happens to its output (a
    # failed write neither kills it nor, with errexit off, ends it; output to /dev/null after one)
    trap '' INT TERM HUP PIPE
    set +e
    echo "owners-check stop: $dir" 2>/dev/null || exec >/dev/null 2>&1
    stop_all; exit 0 ;;
  selftest)
    [ -n "$fixtures" ] || fixtures=$(cd "$(dirname "$0")" && pwd)/owners-check-fixtures
    [ -r "$fixtures/cases" ] || { echo "no cases file in $fixtures" >&2; exit 2; }
    phase_selftest ;;
esac
