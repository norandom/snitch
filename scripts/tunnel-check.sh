#!/usr/bin/env bash
# tunnel-check: the tunnel step of scripts/root-checks.sh on the dev VM (desktop-split increment 5,
# tasks 5.1 to 5.4, Req 7.1 to 7.8). Root runs it, as root-checks.sh runs everything; the API is
# read as the desktop user, as api-check.sh and owners-check.sh read it, and the clients that make
# the flows run as that user, except the one process that must hold the tun device.
#
# What it proves, in monitor mode only (the daemon is started by root-checks.sh with -mode monitor
# and a duration; nothing here sends a write request, changes a mode or touches the kill switch):
#   gotest   T1: the root-tagged test of internal/tunnel runs as real root and passes (a tun this
#            namespace made is evidence, one made in a child namespace and passed over SCM_RIGHTS
#            is not, for a child process either), and every interface it made in the host
#            namespace is gone afterwards (seen created and deleted by `ip monitor link`).
#   run      against the running daemon of the build under test, one pass, every check read on
#            when an earlier one failed:
#            T2  the status has a `tunnels` section with a scan in use, `holders` says
#                `capabilities present`, and no problem other than the list file's own. Passes on
#                a host with no tunnel at all (carriers none, interfaces none).
#            T3  a synthetic tunnel the step makes itself: a python3 helper (root) opens
#                /dev/net/tun, creates a non-persistent interface snitcht<n> (the kernel picks n,
#                a free number; the helper reads the name back) with the address
#                198.51.100.1/32 and the route 198.51.100.0/24 into it, and holds it, sending
#                nothing. The daemon knows a carrier only after a process scan (every 10 s; until
#                then the holder's flows are classed by their route alone, docs/daemon.md
#                "Tunnels"), so the step waits until the status's `held` and `interfaces` name the
#                device, and only then does the helper start its flows and another program its
#                connects. Every event of those flows is judged: the helper's UDP to
#                198.51.100.7:41641 "transport", its connects to ports 53 and 3478 unmarked, the
#                other program's connect to 198.51.100.9:9 "inner" via the device the kernel
#                routes it through, and every verdict and rule as it was for the same destination
#                before the device existed. With an exit node the kernel routes 198.51.100.9 into
#                tailscale0, so T3.5 then checks inner via tailscale0 and does not exercise the
#                synthetic device (the output says so).
#            T4  only with tailscaled holding tailscale0: the real tunnel (the 5.3 note's list).
#                Without Tailscale one skip line says so; that is no failure.
#            T5  the terminal UI of the build under test (scripts/tui-check.sh --tunnel) shows
#                the transport row and the inner row marked, and the egress graph's third line
#                `tunnel transport left out: ...` turns into `... included: ...` after v.
#            T6  after the helper ended: the device it made and every route of 198.51.100.0/24
#                gone.
#            The last line is `RESULT tunnel-check PASS|FAIL`, with the failed check ids and every
#            skipped or not asserted part and its reason in brackets; an interrupt (INT, TERM, HUP)
#            or an abort ends the phase with that line too (FAIL, saying so); so does a PIPE (its
#            output's reader gone), though that line then reaches nobody.
#   stop     the backstop root-checks.sh's trap calls: ends what run started (each process by
#            pid, executable, uid and start time), removes the device only if this run made it
#            and it is still that device (same name and interface index), removes the state
#            directory only if run marked it as its own; a no-op afterwards.
#   selftest replays the hand-written recordings of scripts/tunnel-check-fixtures (written in the
#            daemon's shapes, examples/api.md; not captured from a daemon) through the checks of
#            T2, T3, T4 and T6: exit 0 when every case fails exactly the checks its `cases` line
#            names.
#
# Why the synthetic tunnel cannot cut the operator's session (RDP or SSH from the local network):
# the step adds one interface, one /32 address and one route, all for 198.51.100.0/24 (TEST-NET-2,
# RFC 5737: reserved for documentation, never assigned to a host), more specific than and beside
# the existing routes. It adds no default route and changes no existing route or policy rule; it
# refuses to start when any route inside 198.51.100.0/24 exists in any table, when an address in
# it exists, and when a policy rule names it (then the prefix is in deliberate use on this host,
# and what the kernel would do with the step's flows is not the step's to predict). The
# operator's peer is on the local network, never in that prefix, so no packet of the session can
# be routed into the device. The helper never writes to the device, so nothing enters the host
# from it; it only reads and drops what the host sends into it. IPv6 is disabled on the device
# before it comes up. The device is not persistent: the kernel removes it with its address and its
# routes when the helper's descriptor closes, which happens when the helper ends for any reason
# (SIGTERM from the trap, the death of its parent through PR_SET_PDEATHSIG, its own lifetime of
# 300 s, a crash). The helper asks the kernel for a new device under the pattern snitcht%d, which
# never attaches to an existing device, and refuses a persistent one should it ever get one: nothing
# that was there before is touched, and only the device the helper reported creating (name and
# interface index) is ever deleted by this script. The flows: UDP connects
# send no packet; the helper's UDP to 198.51.100.7:41641 is bound to its own device
# (SO_BINDTODEVICE), so those packets cannot leave through any other interface. The daemon runs in
# monitor mode: it decides nothing about these flows that a verdict could enforce.
#
# usage: scripts/tunnel-check.sh <phase> [options]
#   gotest                          as root: T1
#   run  -d <dir> -s <socket> -u <user> [-t <seconds>]
#                                   as root: T2 to T6 (-t: the read's bound, default 45)
#   stop -d <dir>                   as root: end what run started, remove <dir>
#   selftest [fixtures-dir]         as anyone: the hand-written recordings through the checks
#   -h                              this text
# <dir> is an empty directory root made with mktemp under /tmp, named snitch-tunnel.*
# exit 0 the phase passed, 1 a check failed, 2 usage or the wrong user
set -euo pipefail

usage() {
  cat <<'U'
usage: scripts/tunnel-check.sh <phase> [options]
  gotest                          as root: T1, the root test of internal/tunnel
  run  -d <dir> -s <socket> -u <user> [-t <seconds>]
                                  as root: T2 to T6 against the running daemon
                                  (-t: the bound of the read, default 45)
  stop -d <dir>                   as root: end what run started, remove <dir>
  selftest [fixtures-dir]         as anyone: the hand-written recordings through the checks
  -h                              this text
<dir> is an empty directory root made with mktemp under /tmp, named snitch-tunnel.*
exit 0 the phase passed, 1 a check failed, 2 usage or the wrong user
U
}

phase="" dir="" sock="" user="" bound=45 fixtures=""
while [ $# -gt 0 ]; do
  case $1 in
    gotest|run|stop|selftest) [ -z "$phase" ] || { echo "one phase per run" >&2; exit 2; }; phase=$1 ;;
    -d) [ $# -ge 2 ] || { echo "-d needs a directory" >&2; exit 2; }; dir=$2; shift ;;
    -s) [ $# -ge 2 ] || { echo "-s needs a socket path" >&2; exit 2; }; sock=$2; shift ;;
    -u) [ $# -ge 2 ] || { echo "-u needs a user" >&2; exit 2; }; user=$2; shift ;;
    -t) [ $# -ge 2 ] || { echo "-t needs seconds" >&2; exit 2; }; bound=$2; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "unknown option $1" >&2; usage >&2; exit 2 ;;
    *) [ "$phase" = selftest ] && [ -z "$fixtures" ] || { echo "unexpected argument $1" >&2; exit 2; }; fixtures=$1 ;;
  esac
  shift
done
case "$phase" in
  gotest|selftest) ;;
  stop) [ -n "$dir" ] || { echo "stop needs -d <dir>" >&2; exit 2; } ;;
  run) { [ -n "$dir" ] && [ -n "$sock" ] && [ -n "$user" ]; } || { echo "run needs -d <dir>, -s <socket> and -u <user>" >&2; usage >&2; exit 2; } ;;
  *) echo "name a phase" >&2; usage >&2; exit 2 ;;
esac
{ [[ "$bound" =~ ^[0-9]+$ ]] && [ "$bound" -ge 5 ]; } || { echo "-t wants a number of seconds, at least 5" >&2; exit 2; }
if [ "$phase" != selftest ] && [ "$(id -u)" -ne 0 ]; then echo "$phase runs as root (sudo scripts/root-checks.sh runs it)" >&2; exit 2; fi
if [ "$phase" = run ]; then
  { [ "$user" != root ] && id -u "$user" >/dev/null 2>&1; } || { echo "-u: $user is not a user other than root" >&2; exit 2; }
fi
if [ "$phase" = run ] || [ "$phase" = stop ]; then
  # Root removes this directory: it must be the one root-checks.sh made, nothing else.
  case "$dir" in /tmp/snitch-tunnel.*) ;; *) echo "-d: $dir is not a /tmp/snitch-tunnel.* directory" >&2; exit 2 ;; esac
  case "${dir#/tmp/snitch-tunnel.}" in *[!A-Za-z0-9]*|'') echo "-d: $dir is not a mktemp name" >&2; exit 2 ;; esac
fi

here=$(cd "$(dirname "$0")" && pwd)
doc_net=198.51.100.0/24          # TEST-NET-2: the only prefix the step routes
tun_addr=198.51.100.1            # the helper's interface address (a /32)
transport=198.51.100.7:41641     # the helper's UDP into its own device: transport
dns=198.51.100.7:53              # the helper's connects that stay ordinary
stun=198.51.100.7:3478
inner=198.51.100.9:9             # another program's connect routed into the device: inner
lifetime=300                     # every process this step starts ends by itself after this long
held_bound=25                    # the wait for a process scan to hold the device (scans: every 10 s)
marker=.made-by-tunnel-check     # run's mark on its state directory: only a marked one is removed

failed=0
resfile=""                       # "fail <id>" and "skip <part>: <why>" lines, for the RESULT line
note() { echo "        $*"; }
record() { [ -z "$resfile" ] || printf '%s\n' "$*" >>"$resfile"; }
verdict() { # verdict <ok 0|1> <name> <evidence>
  if [ "$1" -eq 0 ]; then echo "  PASS  $2: $3"; else echo "  FAIL  $2: $3"; failed=$((failed + 1)); record "fail ${2%% *}"; fi
}
skipped() { # skipped <part> <why>: a skip line, kept for the RESULT line
  echo "  skip  $1: $2"
  record "skip $1: $2"
}
result_done=0
result_line() { # result_line <name> [why]: the last line, with why it ended early, what failed and what was skipped
  local fails skips extra="${2:+$2; }"
  result_done=1
  fails=$(sed -n 's/^fail //p' "$resfile" 2>/dev/null | sort -u | paste -sd, - || true)
  skips=$(sed -n 's/^skip //p' "$resfile" 2>/dev/null | paste -sd';' - | sed 's/;/; /g' || true)
  if [ "$failed" -eq 0 ]; then
    [ -z "$skips" ] || extra=" (skipped: $skips)"
    echo "RESULT $1 PASS$extra"
  else
    extra="${extra}failed: ${fails:-none of the checks that ran}"
    [ -z "$skips" ] || extra="$extra; skipped: $skips"
    echo "RESULT $1 FAIL ($extra)"
  fi
}

# -- the python3 part: the helper, the clients, the API reads and the checks
#    helper <lifetime> <addr> <port>          root: creates the tun, its address and route, holds
#                                              it silently; on SIGUSR1 the flows start
#    client <pidfile> <lifetime> <a:p>...      UDP connects to each a:p once a second
#    control <pidfile> <a:p>...                one UDP connect to each a:p, then the exit
#    follow <socket> <out> <pidfile> <lifetime>  subscribe; every line the daemon sends to out
#    scanned <socket> <out> <seconds>          status until a scan is in use, saved to out
#    held <dir> <socket> <seconds>             status until held and interfaces name the device
#    snapshot <socket> <out>                   one 15m snapshot, saved to out
#    wait <dir> <socket> <seconds>             status and the events until T3/T4 can be judged
#    tailscale                                 `tailscale status --json` on stdin: key=value facts
#    route <addr>                              the device `ip -o route get` names (or "-")
#    expect <dir>                              the interface T3.5 and T5 expect the inner flow to
#                                              name ("-": none)
#    check <dir> <T2|T3T4|T6|all>             the checks over the saved files; exit: failures
py=$(cat <<'PY'
import ctypes, fcntl, ipaddress, json, os, re, signal, socket, struct, subprocess, sys, time

DNS_PORT, STUN_PORT = 53, 3478
TUNSETIFF, TUNGETIFF, IFF_TUN, IFF_NO_PI, IFF_PERSIST = 0x400454CA, 0x800454D2, 0x0001, 0x1000, 0x0800
LOCAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
                                          "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128")]   # ask.Local's prefixes
PAYLOAD = b"snitch tunnel-check: transport into its own device\n"
SCAN_NOTE = ("a process is a tunnel carrier only once a process scan has seen it (every 10 s), and until then "
             "its flows are classed by their route alone (docs/daemon.md, Tunnels)")


def say(text):
    print(text, flush=True)


def dest(text):
    addr, port = text.rsplit(":", 1)
    return addr, int(port)


def bounded(seconds):
    # This process ends with its parent (best effort: PR_SET_PDEATHSIG) and after seconds at most;
    # SIGTERM and the alarm end it through SystemExit, so its finally blocks run.
    try:
        ctypes.CDLL(None, use_errno=True).prctl(1, int(signal.SIGTERM))
    except (OSError, AttributeError):
        pass
    if os.getppid() == 1:
        sys.exit(0)
    for sig in (signal.SIGTERM, signal.SIGALRM):
        signal.signal(sig, lambda *_: sys.exit(0))
    signal.alarm(seconds)


def connect_udp(addr, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((addr, port))   # a UDP connect sends no packet; the hook decides it all the same
        return None
    except OSError as e:
        return e.strerror
    finally:
        s.close()


def run_ip(*args):
    r = subprocess.run(["ip"] + list(args), capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("ip %s: %s" % (" ".join(args), (r.stderr or r.stdout).strip()))


def create(pattern):
    # The device, created by this process: TUNSETIFF with a name pattern (`snitcht%d`) makes the
    # kernel allocate a new device under a free name, never attach to an existing one (no device is
    # named with a literal %d); the name is read back. A second guard: a persistent device would
    # be someone else's, and it is refused (detached, nothing of it changed) if one ever came back.
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_CLOEXEC)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", pattern.encode(), IFF_TUN | IFF_NO_PI))
    raw, flags = struct.unpack("16sH22x", fcntl.ioctl(fd, TUNGETIFF, bytes(40)))
    name = raw.split(b"\0", 1)[0].decode()
    if flags & IFF_PERSIST:
        os.close(fd)
        say("error: %s is a persistent device, not one this step created; detached, nothing of it is touched" % name)
        return None, name
    say("created %s ifindex %d" % (name, socket.if_nametoindex(name)))
    return fd, name


def drain(fd):
    n = 0
    while True:
        try:
            if not os.read(fd, 65536):
                return n
            n += 1
        except BlockingIOError:
            return n


def helper(life, addr, port):
    # Root: the tun device, then nothing until SIGUSR1, then the flows. The device is not
    # persistent (no TUNSETPERSIST): the kernel removes it, its address and its routes when this
    # process's descriptor closes.
    go = []
    signal.signal(signal.SIGUSR1, lambda *_: go.append(time.monotonic()))
    bounded(life)
    fd, name = create("snitcht%d")
    if fd is None:
        return 1
    rounds = sent = read = 0
    errors = {}
    try:
        v6 = "/proc/sys/net/ipv6/conf/%s/disable_ipv6" % name
        if os.path.exists(v6):
            with open(v6, "w") as f:
                f.write("1")
        run_ip("address", "add", "198.51.100.1/32", "dev", name)
        run_ip("link", "set", "dev", name, "up")
        run_ip("route", "add", "198.51.100.0/24", "dev", name)
        os.set_blocking(fd, False)
        tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tx.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, name.encode())
        say("ready %s: holding it, no flow until the step says go" % name)
        while not go:
            read += drain(fd)
            time.sleep(0.2)
        say("go: the flows start")
        while True:
            read += drain(fd)
            try:
                tx.sendto(PAYLOAD, (addr, port))
                sent += 1
            except OSError as e:
                errors["send %s:%d" % (addr, port)] = e.strerror
            for p in (DNS_PORT, STUN_PORT):
                err = connect_udp(addr, p)
                if err:
                    errors["connect %s:%d" % (addr, p)] = err
            rounds += 1
            time.sleep(1)
    except (OSError, RuntimeError) as e:
        say("error: %s" % e)
        return 1
    finally:
        say("end: %d rounds, %d sends to %s:%d, %d packets read from %s and dropped%s"
            % (rounds, sent, addr, port, read, name, "; errors: " + json.dumps(errors) if errors else ""))
        os.close(fd)


def write_pid(path):
    with open(path, "w") as f:
        f.write("%d\n" % os.getpid())


def client(pidfile, life, dests):
    bounded(life)
    write_pid(pidfile)
    errors = {}
    try:
        while True:
            for addr, port in dests:
                err = connect_udp(addr, port)
                if err:
                    errors["%s:%d" % (addr, port)] = err
            time.sleep(1)
    finally:
        say("client end%s" % ("; errors: " + json.dumps(errors) if errors else ""))


def control(pidfile, dests):
    write_pid(pidfile)
    for addr, port in dests:
        err = connect_udp(addr, port)
        say("control: udp connect %s:%d%s" % (addr, port, ": " + err if err else ""))


def call(path, req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    try:
        s.connect(path)
        s.sendall((json.dumps(req) + "\n").encode())
        with s.makefile("rb") as lines:
            for raw in lines:
                obj = json.loads(raw)
                if isinstance(obj, dict) and obj.get("id") == req["id"]:
                    return obj
    finally:
        s.close()
    raise RuntimeError("connection closed without a reply")


def save(path, obj):
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps(obj) + "\n")


def follow(path, out, pidfile, life):
    bounded(life)
    write_pid(pidfile)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(path)
    s.sendall(b'{"type":"subscribe","id":1,"events":true,"local":false,"summary":false}\n')
    with open(out, "ab", buffering=0) as f, s.makefile("rb") as lines:
        for raw in lines:
            f.write(raw)
            try:
                obj = json.loads(raw)
            except ValueError:
                continue
            if isinstance(obj, dict) and obj.get("type") == "reply" and obj.get("id") == 1:
                say("subscribed" if obj.get("ok") else "refused: %s" % raw[:200])


def walk(obj, path):
    for key in path.split("."):
        obj = obj.get(key) if isinstance(obj, dict) else None
    return obj


def poll(path, out, bound, done):
    # status about twice a second until done(status) or the bound passes; the last reply saved to
    # out. Exit 0 done, 1 the bound passed, 3 the API did not answer three times running.
    bounded(int(bound) + 30)
    start, failures = time.monotonic(), 0
    while True:
        try:
            reply = call(path, {"type": "status", "id": 1})
            save(out, reply)
            failures = 0
            if done(reply):
                say("after %.1f s" % (time.monotonic() - start))
                return 0
        except (OSError, ValueError, RuntimeError) as e:
            failures += 1
            say("api: %s" % e)
            if failures >= 3:
                return 3
        if time.monotonic() - start >= bound:
            say("not within %d s" % bound)
            return 1
        time.sleep(0.5)


def scanned(path, out, bound):
    # The daemon uses a scan (tunnels.scanned set), or it has no tunnels section at all.
    def done(reply):
        t = walk(reply, "status.tunnels")
        return not isinstance(t, dict) or bool(t.get("scanned"))
    rc = poll(path, out, bound, done)
    return 0 if rc == 1 else rc


def held(d, path, bound):
    # The status's held and interfaces both name the device: a process scan holds the helper as a
    # carrier and an interface read lists the device, so its flows from now on are judged.
    iface = read_facts(d + "/facts").get("iface")

    def done(reply):
        t = walk(reply, "status.tunnels") or {}
        return iface in (t.get("held") or []) and iface in (t.get("interfaces") or [])
    return poll(path, d + "/u/status-held.json", bound, done)


def snapshot(path, out):
    save(out, call(path, {"type": "snapshot", "id": 2, "window": "15m"}))


def read_facts(path):
    facts = {}
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                key, _, value = line.rstrip("\n").partition("=")
                if key:
                    facts[key] = value
    except OSError:
        pass
    return facts


def read_events(path):
    # The subscription as recorded: (line number, event) pairs, the dropped lines' counts and the
    # lines that were not JSON objects.
    events, dropped, bad = [], 0, 0
    try:
        with open(path, "rb") as f:
            for i, raw in enumerate(f):
                try:
                    obj = json.loads(raw)
                except ValueError:
                    bad += 1
                    continue
                if not isinstance(obj, dict):
                    bad += 1
                elif obj.get("type") == "event":
                    events.append((i, obj))
                elif obj.get("type") == "dropped":
                    dropped += obj.get("count", 1) if isinstance(obj.get("count"), int) else 1
    except OSError:
        pass
    return events, dropped, bad


def pid_of(facts, key):
    try:
        return int(facts.get(key, ""))
    except ValueError:
        return -1


def go_line(facts):
    # The subscription's line count when the step started the flows: events from that line on are
    # the judged ones. None when the run recorded no start (then every event is judged).
    v = facts.get("go_line", "")
    return int(v) if v.isdigit() else None


def to(events, pid, target, proto="udp"):
    addr, port = dest(target)
    return [(i, e) for i, e in events if e.get("pid") == pid and e.get("addr") == addr
            and e.get("port") == port and e.get("protocol") == proto]


def judged(facts, items):
    g = go_line(facts)
    return items if g is None else [x for x in items if x[0] >= g]


def expect_inner(facts, tunnels):
    # The interface an inner flow to the inner destination must name: the device the kernel
    # routes it through, when that is a tunnel interface of the daemon's status; else "".
    via = facts.get("inner_route", "-")
    ifaces = tunnels.get("interfaces") if isinstance(tunnels, dict) else None
    return via if isinstance(ifaces, list) and via in ifaces else ""


def needs(facts, events, status):
    # What T3 and T4 still wait for, all of it from the flows the step started; empty when they
    # can be judged.
    want, helper, client = [], pid_of(facts, "helper_pid"), pid_of(facts, "client_pid")
    if not judged(facts, to(events, helper, facts.get("transport", ""))):
        want.append("a helper event to %s" % facts.get("transport"))
    for key in ("dns", "stun"):
        if not judged(facts, to(events, helper, facts.get(key, ""))):
            want.append("a helper event to %s" % facts.get(key))
    if not judged(facts, to(events, client, facts.get("inner", ""))):
        want.append("a client event to %s" % facts.get("inner"))
    if facts.get("ts_peer") and not judged(facts, to(events, client, facts["ts_peer"] + ":9")):
        want.append("a client event to the tailnet peer %s" % facts["ts_peer"])
    return want


def wait(d, path, bound):
    # status (saved as status-after.json) and the recorded events until T3 and T4 can be judged
    # or the bound passes. Exit 0 judged, 1 the bound passed, 3 the API stopped answering.
    bounded(int(bound) + 30)
    facts = read_facts(d + "/facts")
    start, failures = time.monotonic(), 0
    while True:
        try:
            status = call(path, {"type": "status", "id": 3})
            save(d + "/u/status-after.json", status)
            failures = 0
        except (OSError, ValueError, RuntimeError) as e:
            failures += 1
            say("api: %s" % e)
            if failures >= 3:
                return 3
            status = {}
        want = needs(facts, read_events(d + "/u/events.jsonl")[0], status)
        took = time.monotonic() - start
        if not want:
            say("all there %.1f s after the flows started" % took)
            return 0
        if took >= bound:
            say("after %d s still missing: %s" % (bound, "; ".join(want)))
            return 1
        time.sleep(1)


def tailscale_facts(text):
    # `tailscale status --json` (read as the user): backend state, an exit node, one peer's IPv4.
    try:
        st = json.loads(text)
    except ValueError:
        say("ts_state=unreadable")
        return
    say("ts_state=%s" % st.get("BackendState", ""))
    say("ts_exitnode=%s" % ("yes" if st.get("ExitNodeStatus") else "no"))
    peers = [p for p in (st.get("Peer") or {}).values() if isinstance(p, dict)]
    peers.sort(key=lambda p: not p.get("Online"))
    for p in peers:
        v4 = [a for a in p.get("TailscaleIPs") or [] if ":" not in a]
        if v4:
            say("ts_peer=%s" % v4[0])
            say("ts_peer_online=%s" % ("yes" if p.get("Online") else "no"))
            return


def route(addr):
    r = subprocess.run(["ip", "-o", "route", "get", addr], capture_output=True, text=True)
    m = re.search(r"\bdev (\S+)", r.stdout)
    say(m.group(1) if r.returncode == 0 and m else "-")


# -- the checks
def cls(e):
    c = e.get("tunnel") or "ordinary"
    return c + (" via " + e["tunnelVia"] if e.get("tunnelVia") else "")


def runs(items):
    # "ordinary x2, transport x3": the classes of a list of events in stream order, run-length.
    out = []
    for e in items:
        c = cls(e)
        if out and out[-1][0] == c:
            out[-1][1] += 1
        else:
            out.append([c, 1])
    return ", ".join("%s x%d" % (c, n) for c, n in out) or "none"


def tunnels_line(t):
    def names(key):
        v = t.get(key)
        return ", ".join(v) if isinstance(v, list) and v else "none"
    extra = "".join("; %s %s" % (k, t[k]) for k in ("partial", "overBudget", "slow") if t.get(k))
    return "carriers %s; held %s; interfaces %s; holders %s; scanned %s%s" % (
        names("carriers"), names("held"), names("interfaces"), t.get("holders"), t.get("scanned") or '""', extra)


def lost(reply):
    v = walk(reply, "status.counters.egress.counters.event_lost")
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def peerable(addr):
    # ask.Local's complement among global unicast addresses: what a carrier's UDP needs to be transport.
    try:
        a = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    if a.is_multicast or a.is_loopback or a.is_link_local or a.is_unspecified or str(a) == "255.255.255.255":
        return False
    return not any(a in n for n in LOCAL if n.version == a.version)


def rule_of(e):
    return "%s rule %s" % (e.get("verdict"), json.dumps(e.get("rule"), sort_keys=True))


class Checks:
    def __init__(self, d):
        self.d = d
        self.facts = read_facts(d + "/facts")
        self.before = self.load(d + "/u/status-before.json")
        self.after = self.load(d + "/u/status-after.json")
        self.snap = self.load(d + "/u/snapshot.json")
        self.events, self.dropped, self.bad = read_events(d + "/u/events.jsonl")
        self.lines = self.load_lines(d + "/after.txt")
        self.failed = 0

    @staticmethod
    def load(path):
        try:
            with open(path, encoding="utf-8") as f:
                obj = json.load(f)
            return obj if isinstance(obj, dict) else None
        except (OSError, ValueError):
            return None

    @staticmethod
    def load_lines(path):
        try:
            with open(path, encoding="utf-8") as f:
                return [l.rstrip("\n") for l in f]
        except OSError:
            return None

    def record(self, line):
        try:
            with open(self.d + "/result", "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass

    def verdict(self, ok, name, evidence):
        print("  %s  %s: %s" % ("PASS" if ok else "FAIL", name, evidence))
        if not ok:
            self.failed += 1
            self.record("fail " + name.split()[0])

    def skip(self, part, why):
        print("  skip  %s: %s" % (part, why))
        self.record("skip %s: %s" % (part, why))

    def tunnels(self, reply):
        t = walk(reply, "status.tunnels")
        return t if isinstance(t, dict) else None

    def t2(self):
        t = self.tunnels(self.before)
        name = "T2.1 the status has a tunnels section with a scan in use"
        if self.before is None or self.before.get("ok") is not True:
            self.verdict(False, name, "no status reply was read: %s" % json.dumps(self.before)[:200])
            return
        shaped = t is not None and all(isinstance(t.get(k), list) for k in ("carriers", "held", "interfaces")) and isinstance(t.get("holders"), str)
        if not shaped:
            self.verdict(False, name, "tunnels is %s: a daemon without the classification (is the API on?)" % json.dumps(t)[:200])
            return
        self.verdict(bool(t.get("scanned")), name, "tunnels: " + tunnels_line(t))
        if not (t["carriers"] or t["interfaces"]):
            print("  info  T2 a host with no tunnel: carriers none, interfaces none")
        if self.facts.get("list_file") == "yes":
            print("  info  T2 /etc/snitch/tunnels exists: its carriers are listed ones (docs/daemon.md, the list file)")
        self.verdict(t["holders"] == "capabilities present", "T2.2 holders: capabilities present (the daemon runs as root)", "holders %s" % json.dumps(t["holders"]))
        problems = [p for p in t.get("problems") or [] if isinstance(p, str)]
        own = [p for p in problems if p.startswith("tunnel list")]
        other = [p for p in problems if not p.startswith("tunnel list")]
        for p in own:
            print("  info  T2 the list file's own problem: %s" % p)
        self.verdict(not other, "T2.3 no problem besides the list file's", "%d problems, in full: %s" % (len(other), " | ".join(other)) if other else "none")

    def t3(self):
        f = self.facts
        if f.get("setup") != "ok":
            self.skip("T3.1 to T3.8", "no synthetic tunnel (T3.0 says why)")
            return
        t = self.tunnels(self.after) or {}
        iface, exe = f.get("iface"), f.get("helper_exe")
        mentioned = [p for p in t.get("problems") or [] if iface and iface in str(p)]
        seen = exe in (t.get("carriers") or []) and iface in (t.get("held") or []) and iface in (t.get("interfaces") or [])
        self.verdict(seen and not mentioned, "T3.1 the scan holds the helper: carriers %s, held and interfaces %s" % (exe, iface),
                     "tunnels: %s%s%s" % (tunnels_line(t), "; problems naming it: " + " | ".join(mentioned) if mentioned else "",
                                          "; %s" % f["held_wait"] if f.get("held_wait") else ""))
        if f.get("go") == "no":
            self.skip("T3.2 to T3.8", "the flows were not started: the status did not hold %s within %s s (T3.1)" % (iface, f.get("held_bound", "the bound")))
            return
        self.early()
        self.t3_helper()
        self.t3_inner(t)
        self.t3_verdicts()
        self.t3_counters(t)
        self.t3_rows(t)

    def early(self):
        # Events of the helper and the client before the step started the flows: the helper sends
        # nothing before then and the client starts after, so any such line is a fact to show, not
        # a verdict on the daemon.
        g = go_line(self.facts)
        if g is None:
            return
        for key, label in (("helper_pid", "the helper"), ("client_pid", "the client")):
            pid = pid_of(self.facts, key)
            ev = [e for i, e in self.events if e.get("pid") == pid and i < g]
            if ev:
                shown = ", ".join("%s:%s %s" % (e.get("addr"), e.get("port"), cls(e)) for e in ev[:6])
                print("  info  T3 %s (pid %d) sent %d event(s) before the step started its flows (line %d of the subscription): %s. Not judged: %s"
                      % (label, pid, len(ev), g, shown, SCAN_NOTE))

    def t3_helper(self):
        f = self.facts
        helper = pid_of(f, "helper_pid")
        allt = to(self.events, helper, f.get("transport", ""))
        tr = judged(f, allt)
        wrong = [e for _, e in tr if e.get("tunnel") != "transport" or e.get("tunnelVia")]
        why = "%d judged event(s) of pid %d: %s" % (len(tr), helper, runs([e for _, e in tr]))
        first = next((i for i, e in tr if e.get("tunnel") == "transport"), None)
        if any(e.get("tunnel") == "inner" for i, e in tr if first is None or i < first):
            why += ("; inner before transport, so the daemon saw these flows before a process scan named the helper a "
                    "carrier: %s; the step must start them only once the status holds the device" % SCAN_NOTE)
        self.verdict(bool(tr) and not wrong, "T3.2 every judged UDP of the helper to %s is transport" % f.get("transport"), why)
        for key, label in (("dns", "T3.3"), ("stun", "T3.4")):
            ev = judged(f, to(self.events, helper, f.get(key, "")))
            marked = [e for _, e in ev if e.get("tunnel") or e.get("tunnelVia")]
            why = "%d judged event(s) of pid %d: %s" % (len(ev), helper, runs([e for _, e in ev]))
            if not ev:
                why += " (none: no evidence)"
            self.verdict(bool(ev) and not marked, "%s every judged connect of the helper to %s is unmarked" % (label, f.get(key)), why)

    def t3_inner(self, t):
        f = self.facts
        via, client = expect_inner(f, t), pid_of(f, "client_pid")
        ev = judged(f, to(self.events, client, f.get("inner", "")))
        if f.get("inner_route") != f.get("iface"):
            print("  info  T3.5 the kernel routes %s through %s, not %s (an exit node or a policy rule ahead of the main table): %s; "
                  "T3.5 then does not exercise the synthetic device (T3.2 to T3.4 still do: the helper's class follows its pid, and its sends are bound to its device)"
                  % (dest(f.get("inner", "-:0"))[0], f.get("inner_route"), f.get("iface"),
                     "inner via it is expected" if via else "it is no tunnel interface, so no mark is expected"))
            self.record("skip T3.5 on %s: not exercised, the kernel routes %s through %s" % (f.get("iface"), dest(f.get("inner", "-:0"))[0], f.get("inner_route")))
        if via:
            ok = bool(ev) and all(e.get("tunnel") == "inner" and e.get("tunnelVia") == via for _, e in ev)
        else:
            ok = bool(ev) and not [e for _, e in ev if e.get("tunnel") or e.get("tunnelVia")]
        self.verdict(ok, "T3.5 every judged connect of another program to %s is %s" % (f.get("inner"), "inner via " + via if via else "unmarked"),
                     "%d judged event(s) of pid %d: %s" % (len(ev), client, runs([e for _, e in ev])))

    def t3_verdicts(self):
        # Every verdict and rule as it was for the same destination before the device existed: the
        # control process's events, one per destination, are the reference.
        f = self.facts
        problems, compared, refs = [], 0, []
        for key in ("transport", "dns", "stun", "inner"):
            ctl = to(self.events, pid_of(f, "control_pid"), f.get(key, ""))
            if not ctl:
                problems.append("no control event to %s" % f.get(key))
                continue
            ref = rule_of(ctl[0][1])
            refs.append("%s %s" % (f.get(key), ref))
            for pid in (pid_of(f, "helper_pid"), pid_of(f, "client_pid")):
                for _, e in to(self.events, pid, f.get(key, "")):
                    compared += 1
                    if rule_of(e) != ref:
                        problems.append("pid %d to %s: %s (%s), the control's %s" % (pid, f.get(key), rule_of(e), cls(e), ref))
        self.verdict(not problems and compared > 0, "T3.6 verdicts and rules are what they were without the tunnel",
                     "; ".join(problems[:6]) if problems else "%d events compared with the control (pid %s): %s" % (compared, f.get("control_pid"), "; ".join(refs)))

    def t3_counters(self, t):
        b, a = lost(self.before), lost(self.after)
        slow, over = t.get("slow", 0), t.get("overBudget", 0)
        ok = not slow and not over and b is not None and a is not None and a <= b and not self.dropped and not self.bad
        self.verdict(ok, "T3.7 no route lookup cut short or over budget, no event lost, the subscription whole",
                     "slow %s, overBudget %s, event_lost %s -> %s, the subscription: %d events, %d dropped, %d malformed lines"
                     % (slow, over, "not served" if b is None else b, "not served" if a is None else a, len(self.events), self.dropped, self.bad))

    def t3_rows(self, t):
        # A row has the class of its latest event (keyed by program, path and destination, not the
        # pid): the control's ordinary event comes first, the flows' events after it.
        f = self.facts
        entries = (self.snap or {}).get("entries")
        if not isinstance(entries, list):
            self.verdict(False, "T3.8 the rows carry the classes the clients read", "no snapshot read: %s" % json.dumps(self.snap)[:200])
            return
        counting = walk(self.after, "status.counting") is not False
        problems, shown = [], []
        via = expect_inner(f, t)
        for key, want in (("transport", "transport"), ("inner", via and "inner")):
            addr, port = dest(f.get(key, "-:0"))
            rows = [e for e in entries if isinstance(e, dict) and e.get("addr") == addr and e.get("port") == port
                    and e.get("protocol") == "udp" and e.get("path") == f.get("helper_exe") and not e.get("origin")]
            if not rows:
                others = [e for e in entries if isinstance(e, dict) and e.get("addr") == addr and e.get("port") == port]
                problems.append("no row %s %s:%d udp; rows for that destination: %s" % (f.get("helper_exe"), addr, port,
                                ", ".join("%s %s %s" % (e.get("program"), e.get("path") or "(no path)", cls(e)) for e in others) or "none"))
                continue
            r = rows[0]
            shown.append("%s:%d %s bytesSent %s" % (addr, port, cls(r), r.get("bytesSent")))
            if (r.get("tunnel") or "") != (want or ""):
                problems.append("the row %s:%d is %s, want %s" % (addr, port, r.get("tunnel") or "ordinary", want or "ordinary"))
            if want == "inner" and r.get("tunnelVia") != via:
                problems.append("the row %s:%d names %s" % (addr, port, r.get("tunnelVia")))
            if key == "transport" and counting and not (r.get("bytesSent") or 0) > 0:
                problems.append("the transport row has no bytes (the graph's transport line needs them)")
        if not counting:
            shown.append("byte counting is off: bytes not asserted")
        self.verdict(not problems, "T3.8 the rows carry the classes the clients read", "; ".join(problems + shown))

    def t4(self):
        f = self.facts
        if f.get("ts") != "yes":
            print("  skip  T4 the real tunnel: %s. Fine: T3's synthetic tunnel proves the classification on any host." % f.get("ts_why", "no Tailscale"))
            self.record("skip T4: %s" % f.get("ts_why", "no Tailscale"))
            return
        t = self.tunnels(self.after) or {}
        iface, exe = f.get("ts_iface", "tailscale0"), f.get("ts_exe")
        print("  info  T4 tailscaled %s pid %s, %s; backend %s; exit node %s" % (exe, f.get("ts_pid"), iface, f.get("ts_state") or "not read", f.get("ts_exitnode") or "not read"))
        if f.get("ts_exitnode") == "yes":
            print("  info  T4 with an exit node every public destination is inner via %s; tailscaled's own flows stay transport or ordinary (T4.3, T4.4)" % iface)
        mentioned = [p for p in t.get("problems") or [] if iface in str(p)]
        seen = exe in (t.get("carriers") or []) and iface in (t.get("held") or []) and iface in (t.get("interfaces") or [])
        self.verdict(seen and not mentioned, "T4.1 carriers %s, held and interfaces %s" % (exe, iface),
                     "tunnels: %s%s" % (tunnels_line(t), "; problems naming it: " + " | ".join(mentioned) if mentioned else ""))
        if not f.get("ts_peer"):
            self.skip("T4.2", "no tailnet peer with an IPv4 address in `tailscale status` (%s)" % (f.get("ts_state") or "not read"))
        else:
            ev = judged(f, to(self.events, pid_of(f, "client_pid"), f["ts_peer"] + ":9"))
            via = f.get("ts_peer_route")
            ok = bool(ev) and all(e.get("tunnel") == "inner" and e.get("tunnelVia") == via for _, e in ev)
            self.verdict(ok and via == iface, "T4.2 every connect to the peer %s is inner via %s" % (f["ts_peer"], iface),
                         "the kernel routes it through %s; %d event(s) of pid %s: %s" % (via, len(ev), f.get("client_pid"), runs([e for _, e in ev])))
        mine = [e for _, e in self.events if e.get("path") == exe]
        tcp_listed = f.get("ts_listed_tcp") == "yes"

        def carried(e):   # what the daemon classes as transport for a carrier (carriers.go Classify)
            proto_ok = e.get("protocol") == "udp" or (e.get("protocol") == "tcp" and tcp_listed)
            return proto_ok and e.get("port") not in (DNS_PORT, STUN_PORT) and peerable(e.get("addr", ""))
        peers = [e for e in mine if carried(e)]
        if not peers:
            print("  info  T4.3 tailscaled sent nothing classed as transport while the subscription ran (an idle tailnet, or peers reached through DERP only): not asserted")
            self.record("skip T4.3: not asserted, tailscaled sent nothing classed as transport")
        else:
            self.verdict(all(e.get("tunnel") == "transport" and not e.get("tunnelVia") for e in peers), "T4.3 tailscaled's flows to peer endpoints are transport",
                         "%d event(s): %s; to %s" % (len(peers), runs(peers), ", ".join(sorted({"%s:%s %s" % (e.get("addr"), e.get("port"), e.get("protocol")) for e in peers}))[:300]))
        kinds = {"port 53": [e for e in mine if e.get("port") == DNS_PORT], "port 3478": [e for e in mine if e.get("port") == STUN_PORT],
                 "TCP": [e for e in mine if e.get("protocol") == "tcp" and not carried(e)]}
        counted = ", ".join("%s %d" % (k, len(v)) for k, v in kinds.items())
        marked = [e for v in kinds.values() for e in v if e.get("tunnel") or e.get("tunnelVia")]
        if marked or any(kinds.values()):
            self.verdict(not marked, "T4.4 tailscaled's DNS, STUN and %sTCP events are unmarked" % ("local " if tcp_listed else ""),
                         "%s; marked: %s" % (counted, ", ".join("%s:%s %s %s" % (e.get("addr"), e.get("port"), e.get("protocol"), e.get("tunnel")) for e in marked) or "none"))
        else:
            print("  info  T4.4 tailscaled sent nothing to port 53, port 3478 or over TCP while the subscription ran: not asserted")
            self.record("skip T4.4: not asserted, tailscaled sent nothing to port 53, port 3478 or over TCP")

    def t6(self):
        f = self.facts
        iface = f.get("iface")
        if f.get("made") != "yes" or not iface:
            self.skip("T6", "this run made no device (T3.0 says why); nothing of the host's is judged or touched")
            return
        if self.lines is None:
            self.verdict(False, "T6 the helper's interface and routes are gone", "the teardown recorded nothing")
            return
        links = [l[5:] for l in self.lines if l.startswith("link ")]
        routes = [l[6:] for l in self.lines if l.startswith("route ")]
        self.verdict(iface not in links, "T6.1 the interface %s is gone after the helper ended" % iface,
                     "STILL PRESENT: %s, among %d links" % (iface, len(links)) if iface in links else "%d links left, none of them %s" % (len(links), iface))
        self.verdict(not routes, "T6.2 no route inside %s and none via %s is left" % ("198.51.100.0/24", iface),
                     "STILL PRESENT: " + " | ".join(routes) if routes else "none")


def check(d, part):
    c = Checks(d)
    if part in ("T2", "all"):
        c.t2()
    if part in ("T3T4", "all"):
        c.t3()
        c.t4()
    if part in ("T6", "all"):
        c.t6()
    return c.failed


mode, args = sys.argv[1], sys.argv[2:]
if mode == "helper":
    sys.exit(helper(int(args[0]), args[1], int(args[2])))
elif mode == "client":
    client(args[0], int(args[1]), [dest(a) for a in args[2:]])
elif mode == "control":
    control(args[0], [dest(a) for a in args[1:]])
elif mode == "follow":
    follow(args[0], args[1], args[2], int(args[3]))
elif mode == "scanned":
    sys.exit(scanned(args[0], args[1], float(args[2])))
elif mode == "held":
    sys.exit(held(args[0], args[1], float(args[2])))
elif mode == "snapshot":
    snapshot(args[0], args[1])
elif mode == "wait":
    sys.exit(wait(args[0], args[1], float(args[2])))
elif mode == "tailscale":
    tailscale_facts(sys.stdin.read())
elif mode == "route":
    route(args[0])
elif mode == "expect":
    say(expect_inner(read_facts(args[0] + "/facts"), walk(Checks.load(args[0] + "/u/status-after.json"), "status.tunnels")) or "-")
elif mode == "check":
    sys.exit(min(check(args[0], args[1]), 100))
PY
)
pyrun() { python3 -I -c "$py" "$@"; }
# as_user: the words that run a command as the desktop user. An array, not a function: a function
# put in the background is a subshell, and its $! is not the sudo that relays our signals.
as_user=(sudo -u "$user" -H)
udir=""
[ -z "$dir" ] || udir=$dir/u

fact() { printf '%s=%s\n' "$1" "$2" >>"$dir/facts"; }
fact_of() { sed -n "s/^$1=//p" "$dir/facts" 2>/dev/null | tail -n 1; }

# The links of this network namespace through netlink (`ip`): /sys/class/net shows the namespace
# sysfs was mounted in, which need not be this one.
links() { ip -o link show | sed -n 's/^[0-9]\{1,\}: \([^:@ ]\{1,\}\)[:@].*/\1/p'; }
has_link() { ip link show dev "$1" >/dev/null 2>&1; }
ifindex() { ip -o link show dev "$1" 2>/dev/null | sed -n 's/^\([0-9]\{1,\}\): .*/\1/p'; }
# ours: the device this run made, by name and interface index (a name alone can be reused)
ours() { [ "$(fact_of made)" = yes ] && [ -n "$(fact_of ifindex)" ] && [ "$(ifindex "$1")" = "$(fact_of ifindex)" ]; }

# starttime <pid>: the process's start time in clock ticks (field 22 of /proc/<pid>/stat); with
# the pid it names one process for good, a pid alone can be reused
starttime() {
  local s
  s=$(cat "/proc/$1/stat" 2>/dev/null) || return 0
  s=${s##*) }
  # shellcheck disable=SC2086  # the fields after the command name, split on purpose
  set -- $s
  printf '%s' "${20:-}"
}

# alive <pid> <executable> <uid> <start>: that very process still runs (all four match)
alive() {
  [ -n "$4" ] && kill -0 "$1" 2>/dev/null && [ "$(readlink "/proc/$1/exe" 2>/dev/null || true)" = "$2" ] &&
    [ "$(stat -c %u "/proc/$1" 2>/dev/null || true)" = "$3" ] && [ "$(starttime "$1")" = "$4" ]
}

# end <pid> <executable> <uid> <start>: SIGTERM, then SIGKILL after 3 s; no-op for any other process
end() {
  local n=0
  [[ "${1:-}" =~ ^[0-9]+$ ]] || return 0
  alive "$@" || return 0
  kill "$1" 2>/dev/null || true
  while alive "$@" && [ "$n" -lt 30 ]; do sleep 0.1; n=$((n + 1)); done
  if alive "$@"; then kill -9 "$1" 2>/dev/null || true; note "pid $1 did not end on SIGTERM: SIGKILL sent"; fi
}

# pid_file <name>: waits up to 5 s for the user process's pid file, then records its pid and start
pid_file() {
  local n=0 pid
  until [ -s "$udir/$1.pid" ] || [ "$n" -ge 50 ]; do sleep 0.1; n=$((n + 1)); done
  pid=$(cat "$udir/$1.pid" 2>/dev/null || echo -1)
  fact "${1}_pid" "$pid"
  [[ "$pid" =~ ^[0-9]+$ ]] && fact "${1}_start" "$(starttime "$pid")"
  return 0
}

# ended <name> <exit status>: on the way out of a phase that did not reach its RESULT line (an
# interrupt or an abort), the line saying so: every outcome ends in exactly one RESULT line
ended() {
  local why
  [ "$result_done" -eq 0 ] || return 0
  case $2 in
    129) why="ended by SIGHUP (the session went away)" ;; 130) why="interrupted (SIGINT)" ;;
    141) why="ended by SIGPIPE (its output's reader went away)" ;;
    143) why="ended by SIGTERM" ;; *) why="aborted with exit $2" ;;
  esac
  failed=$((failed + 1))
  result_line "$1" "$why"
}

# -- T1: the root test, run as root with the toolchain the DNS root tests use (dns-progtest.sh)
mpid="" mon=""
gotest_cleanup() {
  local rc=$1
  trap '' INT TERM HUP PIPE
  set +e   # a cleanup step that fails must not end the cleanup (errexit would, before the RESULT line)
  [ -z "$mpid" ] || { kill "$mpid" 2>/dev/null; wait "$mpid" 2>/dev/null; }
  [ -z "$mon" ] || rm -f "$mon"
  ended tunnel-root-test "$rc"
  [ -z "$resfile" ] || rm -f "$resfile"
}

phase_gotest() {
  local repo out grc=0 made deleted left before after
  repo=$(cd "$here/.." && pwd)
  trap 'gotest_cleanup $?' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  trap 'exit 141' PIPE
  mon=$(mktemp) resfile=$(mktemp)
  echo "== tunnel root test as root: go test -tags root -count=1 -v -run SameNetns ./internal/tunnel (desktop-split 5.1)"
  echo "   go $(command -v go || echo 'not found') ($(go version 2>/dev/null || true)); tree $repo"
  before=$(links | grep -E '^snitchc?[0-9]+$' || true)
  ip -o monitor link >"$mon" 2>&1 &
  mpid=$!
  sleep 0.5
  out=$(cd "$repo" && unset GOFLAGS && go test -tags root -count=1 -v -run SameNetns ./internal/tunnel 2>&1) || grc=$?
  sleep 0.5
  kill "$mpid" 2>/dev/null || true
  wait "$mpid" 2>/dev/null || true
  mpid=""
  printf '%s\n' "$out" | sed 's/^/        /'
  if [ "$grc" -eq 0 ] && grep -q -- '--- PASS: TestSameNetnsRealDevices' <<<"$out"; then
    verdict 0 "T1.1 the root test ran as root and passed" "go test exit 0, --- PASS: TestSameNetnsRealDevices (own tun evidence; forged over SCM_RIGHTS not; a child in this namespace evidence, in its own namespace not)"
  else
    verdict 1 "T1.1 the root test ran as root and passed" "go test exit $grc; $(grep -E -- '--- (PASS|FAIL|SKIP): TestSameNetnsRealDevices' <<<"$out" || echo 'no result line for TestSameNetnsRealDevices')"
  fi
  # ip monitor prints "N: name: <flags>..." for a new or changed link and "Deleted N: name: ..."
  made=$(sed -n 's/^[0-9]\{1,\}: \([^:@ ]\{1,\}\)[:@].*/\1/p' "$mon" | grep -E '^(snitchc?[0-9]+|tailscale0)$' | sort -u | tr '\n' ' ' || true)
  deleted=$(sed -n 's/^Deleted [0-9]\{1,\}: \([^:@ ]\{1,\}\)[:@].*/\1/p' "$mon" | grep -E '^(snitchc?[0-9]+|tailscale0)$' | sort -u | tr '\n' ' ' || true)
  after=$(links | grep -E '^snitchc?[0-9]+$' || true)
  left=$(comm -13 <(printf '%s\n' "$before" | sort) <(printf '%s\n' "$after" | sort) | tr '\n' ' ')
  [ -z "$before" ] || note "named like the test's interfaces before it ran (not this run's): $(printf '%s' "$before" | tr '\n' ' ')"
  case " $made" in *" tailscale0 "*) note "tailscale0 was created or changed in the host namespace during the test: the forged device is the child namespace's, so this is the host's own Tailscale" ;; esac
  verdict "$([ -z "${left// /}" ] && echo 0 || echo 1)" "T1.2 the test's interfaces in the host namespace are gone" \
    "created in the host namespace: ${made:-none seen} | deleted: ${deleted:-none seen} | left: ${left:-none}"
  result_line tunnel-root-test
  [ "$failed" -eq 0 ]
}

# -- run: T2 to T6
helper_pid="" torn=0 follow_sudo="" client_sudo="" fg_pid=0

# teardown: the client, then the helper; the device and its routes must go with the helper. The
# device is deleted here only if it is still there, this run made it, and it is still that device.
teardown() {
  local iface n=0 uid
  [ "$torn" -eq 0 ] || return 0
  torn=1
  uid=$(id -u "$user" 2>/dev/null || echo -1)
  end "$(fact_of client_pid)" "$(fact_of client_exe)" "$uid" "$(fact_of client_start)"
  [ -z "$client_sudo" ] || { kill "$client_sudo" 2>/dev/null || true; wait "$client_sudo" 2>/dev/null || true; }
  if [ -n "$(fact_of helper_pid)" ]; then
    end "$(fact_of helper_pid)" "$(fact_of helper_exe || true)" 0 "$(fact_of helper_start)"
    [ -n "$(fact_of helper_exe)" ] || end "$(fact_of helper_pid)" "$(fact_of client_exe)" 0 "$(fact_of helper_start)"
    [ -z "$helper_pid" ] || wait "$helper_pid" 2>/dev/null || true
    note "helper: $(grep -E '^(end|error)' "$dir/helper.log" 2>/dev/null | tail -n 2 | tr '\n' ' ')"
  fi
  [ "$(fact_of made)" = yes ] || return 0
  iface=$(fact_of iface)
  while ours "$iface" && [ "$n" -lt 50 ]; do sleep 0.1; n=$((n + 1)); done
  : >"$dir/after.txt"
  links | sed 's/^/link /' >>"$dir/after.txt"
  { ip -o route show table all root "$doc_net" || true; ! has_link "$iface" || ip -o route show table all dev "$iface" || true; } 2>/dev/null | sed 's/^/route /' | sort -u >>"$dir/after.txt"
  if ours "$iface"; then
    echo "!!!!  T6 the interface $iface this run made is STILL PRESENT after its helper ended; removing it: ip link delete $iface"
    ip link delete "$iface" 2>&1 | sed 's/^/        /' || true
  elif has_link "$iface"; then
    note "a device named $iface exists with another interface index than this run's: not this run's, not touched"
  else
    note "the interface $iface is gone: its helper's descriptor closed"
  fi
}

stop_follow() {
  end "$(fact_of follow_pid)" "$(fact_of client_exe)" "$(id -u "$user" 2>/dev/null || echo -1)" "$(fact_of follow_start)"
  [ -z "$follow_sudo" ] || { kill "$follow_sudo" 2>/dev/null || true; wait "$follow_sudo" 2>/dev/null || true; }
  follow_sudo=""
}

# waitable <out> <command...>: the command in the background, its output to <out>, and a wait for
# it: bash runs a trap only between commands, and a wait is one a trapped signal ends at once
# (the cleanup then ends the command too). The sudo pids here, the follower's and the client's are
# children of this shell: until it waits for them, their pids cannot be reused.
waitable() {
  local out=$1 rc=0
  shift
  "$@" >"$out" 2>&1 </dev/null &
  fg_pid=$!
  wait "$fg_pid" || rc=$?
  fg_pid=0
  return "$rc"
}

remove_dir() { # only a directory run marked as its own
  [ -f "$dir/$marker" ] && [ ! -L "$dir" ] && rm -rf "$dir"
}

cleanup_run() {
  local rc=$1
  trap '' INT TERM HUP PIPE
  set +e   # no failed command, a failed write included, may end the cleanup before its end
  if [ "$fg_pid" -ne 0 ]; then kill "$fg_pid" 2>/dev/null; wait "$fg_pid" 2>/dev/null; fi
  teardown
  stop_follow
  ended tunnel-check "$rc"
  remove_dir
}

synthetic() { # T3.0: the helper's device, address and route; the facts the checks read
  local n=0 line existing addrs rules
  existing=$(ip -o route show table all root "$doc_net" 2>&1 || true)
  addrs=$(ip -o address show to "$doc_net" 2>&1 || true)
  rules=$(ip -o rule show 2>&1 | grep -F "${doc_net%.0/24}." || true)
  if [ ! -c /dev/net/tun ]; then note "/dev/net/tun is missing"; return 1; fi
  if [ -n "$existing$addrs$rules" ]; then
    note "this host already has routes, addresses or policy rules for $doc_net: the prefix is in use here, so the step adds nothing beside them and touches none:"
    printf '%s\n' "$existing" "$addrs" "$rules" | sed '/^$/d; s/^/          /'
    return 1
  fi
  python3 -I -c "$py" helper "$lifetime" "${transport%:*}" "${transport##*:}" >"$dir/helper.log" 2>&1 </dev/null &
  helper_pid=$!
  fact helper_pid "$helper_pid"
  fact helper_start "$(starttime "$helper_pid")"
  until line=$(grep -E '^(ready|error)' "$dir/helper.log" 2>/dev/null); do
    if [ "$n" -ge 50 ] || ! kill -0 "$helper_pid" 2>/dev/null; then break; fi
    sleep 0.1; n=$((n + 1))
  done
  # The device is this run's only once the helper said it created it: the name the kernel gave it
  # and its interface index, both from the helper's own line.
  if line=$(grep -E '^created snitcht[0-9]+ ifindex [0-9]+$' "$dir/helper.log" 2>/dev/null); then
    # shellcheck disable=SC2086  # "created <name> ifindex <n>": four words, split on purpose
    set -- $line
    fact made yes; fact iface "$2"; fact ifindex "$4"
  fi
  if [ "$(fact_of made)" != yes ] || ! grep -qx "ready $(fact_of iface): holding it, no flow until the step says go" "$dir/helper.log"; then
    note "helper: $(tail -c 400 "$dir/helper.log" 2>/dev/null)"
    return 1
  fi
  # read once the helper runs python3 for sure (right after the fork it can still be the shell)
  fact helper_exe "$(readlink "/proc/$helper_pid/exe" 2>/dev/null || true)"
  fact inner_route "$(pyrun route "${inner%:*}")"
  fact transport_route "$(pyrun route "${transport%:*}")"
  note "helper python3 ($(fact_of helper_exe)) pid $helper_pid made $(fact_of iface) (ifindex $(fact_of ifindex)): $(ip -o address show dev "$(fact_of iface)" | awk '{print $4}' | tr '\n' ' ')"
  ip -o route show table all root "$doc_net" | sed 's/^/          route: /'
  note "the kernel routes ${inner%:*} through $(fact_of inner_route) and ${transport%:*} through $(fact_of transport_route) (the helper's sends to it are bound to its device)"
}

tailscale_detect() { # T4's facts; never starts, stops or reconfigures anything
  local pid="" exe
  for p in /proc/[0-9]*; do
    [ "$(cat "$p/comm" 2>/dev/null || true)" = tailscaled ] && { pid=${p#/proc/}; break; }
  done
  if [ -z "$pid" ]; then fact ts no; fact ts_why "no tailscaled process on this host"; return; fi
  if ! has_link tailscale0; then fact ts no; fact ts_why "tailscaled (pid $pid) runs without a tailscale0 link (userspace networking, or not up)"; return; fi
  exe=$(readlink "/proc/$pid/exe" 2>/dev/null || true)
  if [ -z "$exe" ]; then fact ts no; fact ts_why "tailscaled (pid $pid): its executable cannot be read"; return; fi
  fact ts yes; fact ts_pid "$pid"; fact ts_iface tailscale0; fact ts_exe "$exe"
  # A list entry `<path or name> tcp` makes tailscaled's TCP to a peer transport (docs/daemon.md).
  fact ts_listed_tcp "$(awk -v p="$exe" -v b="${exe##*/}" '!/^[[:space:]]*#/ && ($1 == p || $1 == b) && $2 == "tcp" {f = 1} END {print f ? "yes" : "no"}' /etc/snitch/tunnels 2>/dev/null || echo no)"
  if command -v tailscale >/dev/null 2>&1; then
    "${as_user[@]}" timeout 10 tailscale status --json 2>/dev/null | pyrun tailscale >>"$dir/facts" || true
  else
    fact ts_state "no tailscale command"
  fi
  [ -z "$(fact_of ts_peer)" ] || fact ts_peer_route "$(pyrun route "$(fact_of ts_peer)")"
}

flows() { # the scan holds the device: then, and only then, the helper's flows and the client
  local hrc=0 wrc=0 dests
  waitable "$dir/held.log" "${as_user[@]}" python3 -I -c "$py" held "$dir" "$sock" "$held_bound" || hrc=$?
  fact held_bound "$held_bound"
  fact held_wait "held wait: $(tr "\n" " " <"$dir/held.log")"
  if [ "$hrc" -ne 0 ]; then
    fact go no
    note "the status did not hold $(fact_of iface) within $held_bound s ($(tr '\n' ' ' <"$dir/held.log")): no flow is started"
    cp "$udir/status-held.json" "$udir/status-after.json" 2>/dev/null || true
    return 1
  fi
  fact go_line "$(wc -l <"$udir/events.jsonl" 2>/dev/null || echo 0)"
  alive "$helper_pid" "$(fact_of helper_exe)" 0 "$(fact_of helper_start)" && kill -USR1 "$helper_pid"
  fact go yes
  note "the status held $(fact_of iface) $(tr '\n' ' ' <"$dir/held.log"); the flows start at line $(fact_of go_line) of the subscription"
  dests="$inner"
  [ -z "$(fact_of ts_peer)" ] || dests="$dests $(fact_of ts_peer):9"
  # shellcheck disable=SC2086  # the destinations are words on purpose
  "${as_user[@]}" python3 -I -c "$py" client "$udir/client.pid" "$lifetime" $dests >"$dir/client.log" 2>&1 </dev/null &
  client_sudo=$!
  pid_file client
  note "client python3 pid $(fact_of client_pid) (as $user): a UDP connect to each of $dests once a second"
  waitable "$dir/wait.log" "${as_user[@]}" python3 -I -c "$py" wait "$dir" "$sock" "$bound" || wrc=$?
  note "the read (bound $bound s): $(tr '\n' ' ' <"$dir/wait.log")"
  [ "$wrc" -ne 3 ] || note "the API stopped answering during the read (the daemon ended?)"
}

phase_run() {
  local rc=0 trc=0 out via n
  echo "== tunnel-check as root; the API read as $user through $sock; the synthetic tunnel in $doc_net"
  { [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(stat -c %u "$dir")" = 0 ] && [ -z "$(ls -A "$dir")" ]; } || { echo "-d: $dir is not an empty directory of root's" >&2; exit 2; }
  for tool in python3 ip sudo timeout; do command -v "$tool" >/dev/null 2>&1 || { echo "$tool is needed" >&2; exit 2; }; done
  trap 'cleanup_run $?' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  trap 'exit 141' PIPE
  echo "run $$" >"$dir/$marker"
  resfile=$dir/result
  chmod 0755 "$dir"
  install -d -o "$user" -m 0700 "$udir"
  : >"$dir/facts"
  for k in transport dns stun inner; do fact "$k" "${!k}"; done
  fact list_file "$([ -e /etc/snitch/tunnels ] && echo yes || echo no)"
  fact client_exe "$(realpath "$(command -v python3)")"

  "${as_user[@]}" python3 -I -c "$py" follow "$sock" "$udir/events.jsonl" "$udir/follow.pid" "$lifetime" >"$dir/follow.log" 2>&1 </dev/null &
  follow_sudo=$!
  pid_file follow
  n=0; until grep -qx subscribed "$dir/follow.log" 2>/dev/null; do [ "$n" -lt 50 ] || break; sleep 0.1; n=$((n + 1)); done
  grep -qx subscribed "$dir/follow.log" 2>/dev/null || note "the subscription did not start: $(tail -c 300 "$dir/follow.log" 2>/dev/null)"

  # T2: the status before the synthetic tunnel, once the daemon uses a scan (up to 15 s)
  waitable "$dir/scanned.log" "${as_user[@]}" python3 -I -c "$py" scanned "$sock" "$udir/status-before.json" 15 || true
  sed 's/^/        /' "$dir/scanned.log"
  pyrun check "$dir" T2 || failed=$((failed + $?))

  # The control: the four destinations from a program that holds no tun, before the device exists
  out=$("${as_user[@]}" python3 -I -c "$py" control "$udir/control.pid" "$transport" "$dns" "$stun" "$inner" 2>&1) || true
  fact control_pid "$(cat "$udir/control.pid" 2>/dev/null || echo -1)"
  note "control python3 pid $(fact_of control_pid): $(printf '%s' "$out" | tr '\n' ';')"

  tailscale_detect
  if synthetic; then
    fact setup ok
    verdict 0 "T3.0 the synthetic tunnel" "$(fact_of iface) made with $tun_addr/32 and the route $doc_net, held by pid $helper_pid, no flow yet"
    flows || true
  else
    fact setup failed
    verdict 1 "T3.0 the synthetic tunnel" "not set up (the lines above say why); T3 and T5 are skipped, T6 judges only a device this run made"
    "${as_user[@]}" python3 -I -c "$py" scanned "$sock" "$udir/status-after.json" 0 >/dev/null || true
  fi
  "${as_user[@]}" python3 -I -c "$py" snapshot "$sock" "$udir/snapshot.json" 2>&1 | sed 's/^/        /' || true
  pyrun check "$dir" T3T4 || failed=$((failed + $?))

  # T5: the terminal UI of this tree, read in a pseudo-terminal by tui-check.sh's harness
  if [ "$(fact_of go)" = yes ]; then
    via=$(pyrun expect "$dir")
    waitable "$dir/tui.log" "${as_user[@]}" "$here/tui-check.sh" -api "$sock" --tunnel "$via,$transport,$inner" || trc=$?
    sed 's/^/        /' "$dir/tui.log"
    verdict "$([ "$trc" -eq 0 ] && echo 0 || echo 1)" "T5 the terminal UI marks both rows and v moves transport into the graph" "tui-check.sh --tunnel exit $trc"
  else
    skipped T5 "no flows of the synthetic tunnel to show (T3.0, T3.1)"
  fi

  teardown
  pyrun check "$dir" T6 || failed=$((failed + $?))
  stop_follow
  echo "tunnel-check: $failed failed checks"
  result_line tunnel-check
  [ "$failed" -eq 0 ] || rc=1
  return "$rc"
}

phase_stop() { # the backstop of root-checks.sh's trap: whatever run left, and the directory
  # It runs whole whatever happens to its output: a write that fails (a closed pipe, a revoked
  # terminal) neither kills it (SIGPIPE ignored) nor ends it (no errexit), and output goes to
  # /dev/null from the first failed write on.
  trap '' INT TERM HUP PIPE
  set +e
  echo "tunnel-check stop: $dir" 2>/dev/null || exec >/dev/null 2>&1
  [ -d "$dir" ] || return 0
  [ ! -L "$dir" ] && [ "$(stat -c %u "$dir")" = 0 ] || { echo "-d: $dir is not root's" >&2; return 2; }
  if [ ! -f "$dir/$marker" ]; then
    rmdir "$dir" 2>/dev/null || echo "tunnel-check stop: $dir is not marked as run's own: left as it is" >&2
    return 0
  fi
  udir=$dir/u
  user=$(stat -c %U "$udir" 2>/dev/null || echo root)
  teardown
  stop_follow
  remove_dir
  echo "tunnel-check stop: what the run left is ended and $dir is removed"
}

phase_selftest() { # every case of the fixtures' cases file through the checks: exactly its failures
  local name want facts before after events snap left rc bad=0 n=0 out tmp got
  echo "== tunnel-check selftest: the hand-written recordings of $fixtures through the checks"
  tmp=$(mktemp -d)
  # shellcheck disable=SC2064  # expand now: the path is fixed for this run
  trap "rm -rf '$tmp'" EXIT
  mkdir "$tmp/u"
  while read -r name want facts before after events snap left; do
    case $name in ''|'#'*) continue ;; esac
    n=$((n + 1))
    cp "$fixtures/$facts" "$tmp/facts"; cp "$fixtures/$before" "$tmp/u/status-before.json"
    cp "$fixtures/$after" "$tmp/u/status-after.json"; cp "$fixtures/$events" "$tmp/u/events.jsonl"
    cp "$fixtures/$snap" "$tmp/u/snapshot.json"; cp "$fixtures/$left" "$tmp/after.txt"
    rm -f "$tmp/result"
    out=$(pyrun check "$tmp" all 2>&1) && rc=0 || rc=$?
    got=$(grep -oE '^  FAIL  T[0-9]+(\.[0-9]+)?' <<<"$out" | awk '{print $2}' | sort -u | paste -sd, - || true)
    [ -n "$got" ] || got=-
    if grep -q 'Traceback' <<<"$out" || ! grep -q '^  \(PASS\|FAIL\)  ' <<<"$out"; then
      echo "  BAD   $name: the checks crashed instead of giving a verdict"; bad=$((bad + 1))
    elif [ "$got" = "$want" ] && { [ "$want" = - ] && [ "$rc" -eq 0 ] || [ "$rc" -ge 1 ]; }; then
      echo "  ok    $name: expected failures $want, the checks failed $got"
    else
      echo "  BAD   $name: expected failures $want, the checks failed $got (exit $rc)"; bad=$((bad + 1))
    fi
    printf '%s\n' "$out" | sed 's/^/        /'
  done <"$fixtures/cases"
  echo "selftest: $n cases, $bad not as expected"
  [ "$bad" -eq 0 ] && [ "$n" -gt 0 ]
}

case "$phase" in
  gotest) phase_gotest ;;
  run) phase_run ;;
  stop) phase_stop ;;
  selftest)
    [ -n "$fixtures" ] || fixtures=$here/tunnel-check-fixtures
    [ -r "$fixtures/cases" ] || { echo "no cases file in $fixtures" >&2; exit 2; }
    phase_selftest ;;
esac
