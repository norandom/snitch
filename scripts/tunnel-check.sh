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
#                /dev/net/tun, attaches the non-persistent interface snitcht<pid> with the address
#                198.51.100.1/32 and the route 198.51.100.0/24 into it, and holds it. Once a
#                scan has seen it, the helper's UDP to 198.51.100.7:41641 must be "transport",
#                its connects to 198.51.100.7 ports 53 and 3478 unmarked, another program's
#                connect to 198.51.100.9:9 "inner" via the interface the kernel routes it
#                through (the helper's, without an exit node), and every verdict and rule as
#                they were for the same destinations before the interface existed.
#            T4  only with tailscaled holding tailscale0: the real tunnel (the 5.3 note's list).
#                Without Tailscale one skip line says so; that is no failure.
#            T5  the terminal UI of the build under test (scripts/tui-check.sh --tunnel) shows
#                the transport row and the inner row marked, and the egress graph's third line
#                `tunnel transport left out: ...` turns into `... included: ...` after v.
#            T6  after the helper ended: its interface and every route of 198.51.100.0/24 gone.
#   stop     the backstop root-checks.sh's trap calls: ends what run started, removes the
#            interface if it is still there, removes the state directory; a no-op afterwards.
#   selftest replays the recordings of scripts/tunnel-check-fixtures through the checks of T2,
#            T3, T4 and T6: exit 0 when every case gives the verdict its line in `cases` names.
#
# Why the synthetic tunnel cannot cut the operator's session (RDP or SSH from the local network):
# the step adds one interface, one /32 address and one route, all for 198.51.100.0/24 (TEST-NET-2,
# RFC 5737: reserved for documentation, never assigned to a host), more specific than and beside
# the existing routes. It adds no default route, changes no existing route or policy rule (it
# refuses to start when any route inside 198.51.100.0/24 exists in any table), and the operator's
# peer is on the local network, never in that prefix, so no packet of the session can be routed
# into the device. The helper never writes to the device, so nothing enters the host from it; it
# only reads and drops what the host sends into it. IPv6 is disabled on the device before it comes
# up. The device is not persistent: the kernel removes it with its address and its routes when the
# helper's descriptor closes, which happens when the helper ends for any reason (SIGTERM from the
# trap, the death of its parent through PR_SET_PDEATHSIG, its own lifetime of 300 s, a crash).
# The flows: UDP connects send no packet; the helper's UDP to 198.51.100.7:41641 is bound to its
# own device (SO_BINDTODEVICE), so those packets cannot leave through any other interface. The
# daemon runs in monitor mode: it decides nothing about these flows that a verdict could enforce.
#
# usage: scripts/tunnel-check.sh <phase> [options]
#   gotest                          as root: T1
#   run  -d <dir> -s <socket> -u <user> [-t <seconds>]
#                                   as root: T2 to T6 (-t: the read's bound, default 45)
#   stop -d <dir>                   as root: end what run started, remove <dir>
#   selftest [fixtures-dir]         as anyone: the recordings through the checks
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
  selftest [fixtures-dir]         as anyone: the recordings through the checks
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

failed=0
note() { echo "        $*"; }
verdict() { # verdict <ok 0|1> <name> <evidence>
  if [ "$1" -eq 0 ]; then echo "  PASS  $2: $3"; else echo "  FAIL  $2: $3"; failed=$((failed + 1)); fi
}

# -- the python3 part: the helper, the clients, the API reads and the checks
#    helper <lifetime> <addr> <port>          root: the tun, its address and route, then the flows
#    client <pidfile> <lifetime> <a:p>...      UDP connects to each a:p once a second
#    control <pidfile> <a:p>...                one UDP connect to each a:p, then the exit
#    follow <socket> <out> <pidfile> <lifetime>  subscribe; every line the daemon sends to out
#    scanned <socket> <out> <seconds>          status until a scan is in use, saved to out
#    snapshot <socket> <out>                   one 15m snapshot, saved to out
#    wait <dir> <socket> <seconds>             status and the events until T3/T4 can be judged
#    tailscale                                 `tailscale status --json` on stdin: key=value facts
#    route <addr>                              the device `ip -o route get` names (or "-")
#    expect <dir>                              the interface T3.5 and T5 expect the inner flow to name ("-": none)
#    check <dir> <T2|T3T4|T6|all>             the checks over the saved files; exit: failures
py=$(cat <<'PY'
import ctypes, fcntl, ipaddress, json, os, re, signal, socket, struct, subprocess, sys, time

DNS_PORT, STUN_PORT = 53, 3478
TUNSETIFF, IFF_TUN, IFF_NO_PI = 0x400454CA, 0x0001, 0x1000
LOCAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
                                          "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128")]   # ask.Local's prefixes
PAYLOAD = b"snitch tunnel-check: transport into its own device\n"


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


def helper(life, addr, port):
    # Root: the tun device and its flows. The device is not persistent (no TUNSETPERSIST): the
    # kernel removes it, its address and its routes when this process's descriptor closes.
    bounded(life)
    name = "snitcht%d" % os.getpid()
    try:
        socket.if_nametoindex(name)   # netlink's view of this network namespace, as `ip` has it
        exists = True
    except OSError:
        exists = False
    if exists:
        say("error: an interface %s exists already; nothing done" % name)
        return 1
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_CLOEXEC)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", name.encode(), IFF_TUN | IFF_NO_PI))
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
        say("ready %s" % name)
        while True:
            while True:
                try:
                    if not os.read(fd, 65536):
                        break
                    read += 1
                except BlockingIOError:
                    break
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


def scanned(path, out, bound):
    # status until the daemon uses a scan (tunnels.scanned set), or it has no tunnels section,
    # or the bound passes; the last reply saved. Exit 0, or 3 when the API did not answer.
    deadline = time.monotonic() + bound
    while True:
        try:
            reply = call(path, {"type": "status", "id": 1})
        except (OSError, ValueError, RuntimeError) as e:
            say("api: %s" % e)
            return 3
        save(out, reply)
        t = walk(reply, "status.tunnels")
        if not isinstance(t, dict) or t.get("scanned") or time.monotonic() >= deadline:
            return 0
        time.sleep(1)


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
    # The subscription as recorded: (stream index, event) pairs, the dropped lines' counts and
    # the lines that were not JSON objects.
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


def to(events, pid, target, proto="udp"):
    addr, port = dest(target)
    return [(i, e) for i, e in events if e.get("pid") == pid and e.get("addr") == addr
            and e.get("port") == port and e.get("protocol") == proto]


def first_transport(facts, events):
    found = [i for i, e in to(events, pid_of(facts, "helper_pid"), facts.get("transport", "")) if e.get("tunnel") == "transport"]
    return found[0] if found else None


def expect_inner(facts, tunnels):
    # The interface an inner flow to the inner destination must name: the device the kernel
    # routes it through, when that is a tunnel interface of the daemon's status; else "".
    via = facts.get("inner_route", "-")
    ifaces = tunnels.get("interfaces") if isinstance(tunnels, dict) else None
    return via if isinstance(ifaces, list) and via in ifaces else ""


def needs(facts, events, status):
    # What T3 and T4 still wait for; empty when they can be judged.
    want = []
    t = walk(status, "status.tunnels") or {}
    if facts.get("iface") not in (t.get("held") or []):
        want.append("the scan holding %s" % facts.get("iface"))
    first = first_transport(facts, events)
    if first is None:
        want.append("the helper's transport event")
    else:
        for key in ("dns", "stun"):
            if not [i for i, _ in to(events, pid_of(facts, "helper_pid"), facts.get(key, "")) if i > first]:
                want.append("a helper event to %s after it was recognised" % facts.get(key))
    via = expect_inner(facts, t)
    mine = to(events, pid_of(facts, "client_pid"), facts.get("inner", ""))
    if not [e for _, e in mine if (e.get("tunnel") == "inner") == bool(via)]:
        want.append("the client's %s event to %s" % ("inner" if via else "ordinary", facts.get("inner")))
    if facts.get("ts_peer"):
        peer = to(events, pid_of(facts, "client_pid"), facts["ts_peer"] + ":9")
        if not [e for _, e in peer if e.get("tunnel") == "inner"]:
            want.append("the client's inner event to the tailnet peer %s" % facts["ts_peer"])
    return want


def wait(d, path, bound):
    # status (saved as status-after.json) and the recorded events until T3 and T4 can be judged
    # or the bound passes. Exit 0 judged, 1 the bound passed, 3 the API stopped answering.
    facts = read_facts(d + "/facts")
    start = time.monotonic()
    failures = 0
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
        events, _, _ = read_events(d + "/u/events.jsonl")
        want = needs(facts, events, status)
        took = time.monotonic() - start
        if not want:
            say("all there after %.1f s" % took)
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
def runs(items):
    # "ordinary x2, transport x3": the classes of a list of events in stream order, run-length.
    out = []
    for e in items:
        c = e.get("tunnel") or "ordinary"
        if e.get("tunnelVia"):
            c += " via " + e["tunnelVia"]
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

    def verdict(self, ok, name, evidence):
        print("  %s  %s: %s" % ("PASS" if ok else "FAIL", name, evidence))
        if not ok:
            self.failed += 1

    def tunnels(self, reply):
        t = walk(reply, "status.tunnels")
        return t if isinstance(t, dict) else None

    def t2(self):
        t = self.tunnels(self.before)
        if self.before is None or self.before.get("ok") is not True:
            self.verdict(False, "T2.1 the status has a tunnels section with a scan in use", "no status reply was read: %s" % json.dumps(self.before)[:200])
            return
        shaped = t is not None and all(isinstance(t.get(k), list) for k in ("carriers", "held", "interfaces")) and isinstance(t.get("holders"), str)
        if not shaped:
            self.verdict(False, "T2.1 the status has a tunnels section with a scan in use", "tunnels is %s: a daemon without the classification (is the API on?)" % json.dumps(t)[:200])
            return
        self.verdict(bool(t.get("scanned")), "T2.1 the status has a tunnels section with a scan in use", "tunnels: " + tunnels_line(t))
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
            print("  skip  T3.1 to T3.8: no synthetic tunnel (T3.0 says why)")
            return
        t = self.tunnels(self.after) or {}
        iface, exe = f.get("iface"), f.get("helper_exe")
        mentioned = [p for p in t.get("problems") or [] if iface and iface in str(p)]
        seen = exe in (t.get("carriers") or []) and iface in (t.get("held") or []) and iface in (t.get("interfaces") or [])
        self.verdict(seen and not mentioned, "T3.1 the scan holds the helper: carriers %s, held and interfaces %s" % (exe, iface),
                     "tunnels: %s%s" % (tunnels_line(t), "; problems naming it: " + " | ".join(mentioned) if mentioned else ""))
        helper, first = pid_of(f, "helper_pid"), first_transport(f, self.events)
        tr = to(self.events, helper, f.get("transport", ""))
        flipped = [e for i, e in tr if first is not None and i > first and e.get("tunnel") != "transport"]
        odd = [e for _, e in tr if e.get("tunnelVia") or e.get("tunnel") not in (None, "transport")]
        self.verdict(first is not None and not flipped and not odd, "T3.2 the helper's UDP to %s is transport once recognised" % f.get("transport"),
                     "%d event(s) of pid %d: %s" % (len(tr), helper, runs([e for _, e in tr])))
        for key, label in (("dns", "T3.3"), ("stun", "T3.4")):
            ev = to(self.events, helper, f.get(key, ""))
            marked = [e for _, e in ev if e.get("tunnel") or e.get("tunnelVia")]
            later = [e for i, e in ev if first is not None and i > first]
            why = "%d event(s) of pid %d: %s; %d after its first transport event" % (len(ev), helper, runs([e for _, e in ev]), len(later))
            if not marked and not later:
                why += " (none after it was recognised: no evidence)"
            self.verdict(not marked and bool(later), "%s the helper's connects to %s stay unmarked" % (label, f.get(key)), why)
        self.t3_inner(t)
        self.t3_verdicts()
        self.t3_counters(t)
        self.t3_rows(t)

    def t3_inner(self, t):
        f = self.facts
        via, client = expect_inner(f, t), pid_of(f, "client_pid")
        ev = to(self.events, client, f.get("inner", ""))
        if f.get("inner_route") != f.get("iface"):
            print("  info  T3.5 the kernel routes %s through %s, not %s (an exit node or a policy rule ahead of the main table): %s"
                  % (dest(f.get("inner", "-:0"))[0], f.get("inner_route"), f.get("iface"), "inner via it is expected" if via else "it is no tunnel interface, so no mark is expected"))
        if via:
            first = [i for i, e in ev if e.get("tunnel") == "inner"]
            wrong = [e for _, e in ev if e.get("tunnel") == "transport" or (e.get("tunnel") == "inner" and e.get("tunnelVia") != via)]
            back = [e for i, e in ev if first and i > first[0] and e.get("tunnel") != "inner"]
            ok = bool(first) and not wrong and not back
        else:
            ok = bool(ev) and not [e for _, e in ev if e.get("tunnel") or e.get("tunnelVia")]
        self.verdict(ok, "T3.5 another program's connect to %s is %s" % (f.get("inner"), "inner via " + via if via else "unmarked"),
                     "%d event(s) of pid %d: %s" % (len(ev), client, runs([e for _, e in ev])))

    def t3_verdicts(self):
        # Every verdict and rule as it was for the same destination before the interface existed:
        # the control process's events, one per destination, are the reference.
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
                        problems.append("pid %d to %s: %s (%s), the control's %s" % (pid, f.get(key), rule_of(e), e.get("tunnel") or "ordinary", ref))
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
        f = self.facts
        entries = (self.snap or {}).get("entries")
        if not isinstance(entries, list):
            self.verdict(False, "T3.8 the rows carry the classes", "no snapshot read: %s" % json.dumps(self.snap)[:200])
            return
        counting = walk(self.after, "status.counting") is not False
        problems, shown = [], []
        for key, want in (("transport", "transport"), ("inner", expect_inner(f, t) and "inner")):
            addr, port = dest(f.get(key, "-:0"))
            rows = [e for e in entries if isinstance(e, dict) and e.get("addr") == addr and e.get("port") == port
                    and e.get("protocol") == "udp" and e.get("path") == f.get("helper_exe") and not e.get("origin")]
            if not rows:
                others = [e for e in entries if isinstance(e, dict) and e.get("addr") == addr and e.get("port") == port]
                problems.append("no row %s %s:%d udp; rows for that destination: %s" % (f.get("helper_exe"), addr, port,
                                ", ".join("%s %s %s" % (e.get("program"), e.get("path") or "(no path)", e.get("tunnel") or "ordinary") for e in others) or "none"))
                continue
            r = rows[0]
            shown.append("%s:%d %s bytesSent %s" % (addr, port, (r.get("tunnel") or "ordinary") + (" via " + r["tunnelVia"] if r.get("tunnelVia") else ""), r.get("bytesSent")))
            if (r.get("tunnel") or "") != (want or ""):
                problems.append("the row %s:%d is %s, want %s" % (addr, port, r.get("tunnel") or "ordinary", want or "ordinary"))
            if want == "inner" and r.get("tunnelVia") != expect_inner(f, t):
                problems.append("the row %s:%d names %s" % (addr, port, r.get("tunnelVia")))
            if key == "transport" and counting and not (r.get("bytesSent") or 0) > 0:
                problems.append("the transport row has no bytes (the graph's transport line needs them)")
        self.verdict(not problems, "T3.8 the rows carry the classes the clients read", "; ".join(problems + shown))

    def t4(self):
        f = self.facts
        if f.get("ts") != "yes":
            print("  skip  T4 the real tunnel: %s. Fine: T3's synthetic tunnel proves the classification on any host." % f.get("ts_why", "no Tailscale"))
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
            print("  skip  T4.2 no tailnet peer with an IPv4 address in `tailscale status` (%s)" % (f.get("ts_state") or "not read"))
        else:
            ev = to(self.events, pid_of(f, "client_pid"), f["ts_peer"] + ":9")
            via = f.get("ts_peer_route")
            ok = any(e.get("tunnel") == "inner" and e.get("tunnelVia") == via for _, e in ev) and not [e for _, e in ev if e.get("tunnel") == "transport"]
            self.verdict(ok and via == iface, "T4.2 a connect to the peer %s is inner via %s" % (f["ts_peer"], iface),
                         "the kernel routes it through %s; %d event(s) of pid %s: %s" % (via, len(ev), f.get("client_pid"), runs([e for _, e in ev])))
        mine = [e for _, e in self.events if e.get("path") == exe]
        peers = [e for e in mine if e.get("protocol") == "udp" and e.get("port") not in (DNS_PORT, STUN_PORT) and peerable(e.get("addr", ""))]
        if not peers:
            print("  info  T4.3 tailscaled sent no UDP to a peer endpoint while the subscription ran (an idle tailnet, or peers reached through DERP only): not asserted")
        else:
            self.verdict(all(e.get("tunnel") == "transport" and not e.get("tunnelVia") for e in peers), "T4.3 tailscaled's UDP to peer endpoints is transport",
                         "%d event(s): %s; to %s" % (len(peers), runs(peers), ", ".join(sorted({"%s:%s" % (e.get("addr"), e.get("port")) for e in peers}))[:300]))
        kinds = {"port 53": [e for e in mine if e.get("port") == DNS_PORT], "port 3478": [e for e in mine if e.get("port") == STUN_PORT],
                 "TCP": [e for e in mine if e.get("protocol") == "tcp"]}
        counted = ", ".join("%s %d" % (k, len(v)) for k, v in kinds.items())
        marked = [e for v in kinds.values() for e in v if e.get("tunnel") or e.get("tunnelVia")]
        if marked or any(kinds.values()):
            self.verdict(not marked, "T4.4 tailscaled's DNS, STUN and TCP events are unmarked",
                         "%s; marked: %s" % (counted, ", ".join("%s:%s %s %s" % (e.get("addr"), e.get("port"), e.get("protocol"), e.get("tunnel")) for e in marked) or "none"))
        else:
            print("  info  T4.4 tailscaled sent nothing to port 53, port 3478 or over TCP while the subscription ran: not asserted")

    def t6(self):
        f = self.facts
        iface = f.get("iface")
        if not iface:
            print("  skip  T6 no interface was made (T3.0 says why)")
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

# alive <pid> <executable> [uid]: the process exists, runs that executable and (given) has that uid
alive() {
  kill -0 "$1" 2>/dev/null && [ "$(readlink "/proc/$1/exe" 2>/dev/null || true)" = "$2" ] &&
    { [ $# -lt 3 ] || [ "$(stat -c %u "/proc/$1" 2>/dev/null || true)" = "$3" ]; }
}

# end <pid> <executable> [uid]: SIGTERM, then SIGKILL after 3 s; no-op for a pid that is not it
end() {
  local n=0
  [[ "${1:-}" =~ ^[0-9]+$ ]] || return 0
  alive "$@" || return 0
  kill "$1" 2>/dev/null || true
  while alive "$@" && [ "$n" -lt 30 ]; do sleep 0.1; n=$((n + 1)); done
  if alive "$@"; then kill -9 "$1" 2>/dev/null || true; note "pid $1 did not end on SIGTERM: SIGKILL sent"; fi
}

# -- T1: the root test, run as root with the toolchain the DNS root tests use (dns-progtest.sh)
phase_gotest() {
  local repo mon out grc=0 made deleted left before after
  repo=$(cd "$here/.." && pwd)
  echo "== tunnel root test as root: go test -tags root -count=1 -v -run SameNetns ./internal/tunnel (desktop-split 5.1)"
  echo "   go $(command -v go || echo 'not found') ($(go version 2>/dev/null || true)); tree $repo"
  mon=$(mktemp)
  # shellcheck disable=SC2064  # expand now: the path is fixed for this run
  trap "rm -f '$mon'" EXIT
  before=$(links | grep -E '^snitchc?[0-9]+$' || true)
  ip -o monitor link >"$mon" 2>&1 &
  local mpid=$!
  sleep 0.5
  out=$(cd "$repo" && unset GOFLAGS && go test -tags root -count=1 -v -run SameNetns ./internal/tunnel 2>&1) || grc=$?
  sleep 0.5
  kill "$mpid" 2>/dev/null || true
  wait "$mpid" 2>/dev/null || true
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
  rm -f "$mon"
  echo "tunnel-check gotest: $failed failed checks"
  [ "$failed" -eq 0 ]
}

# -- run: T2 to T6
started_follow=0 started_client=0 helper_pid="" torn=0

teardown() { # the client, then the helper; the interface and its routes must go with the helper
  local iface n=0 exe
  [ "$torn" -eq 0 ] || return 0
  torn=1
  exe=$(fact_of client_exe)
  if [ "$started_client" -eq 1 ]; then
    end "$(cat "$udir/client.pid" 2>/dev/null || true)" "$exe" "$(id -u "$user")"
    [ -z "${client_sudo:-}" ] || { kill "$client_sudo" 2>/dev/null || true; wait "$client_sudo" 2>/dev/null || true; }
  fi
  iface=$(fact_of iface)
  if [ -n "$helper_pid" ]; then
    end "$helper_pid" "$(fact_of helper_exe)" 0
    wait "$helper_pid" 2>/dev/null || true
    note "helper: $(grep -E '^(end|error)' "$dir/helper.log" 2>/dev/null | tail -n 2 | tr '\n' ' ')"
  fi
  [ -n "$iface" ] || return 0
  while has_link "$iface" && [ "$n" -lt 50 ]; do sleep 0.1; n=$((n + 1)); done
  : >"$dir/after.txt"
  links | sed 's/^/link /' >>"$dir/after.txt"
  { ip -o route show table all root "$doc_net" || true; ! has_link "$iface" || ip -o route show table all dev "$iface" || true; } 2>/dev/null | sed 's/^/route /' | sort -u >>"$dir/after.txt"
  has_link "$iface" || note "the interface $iface is gone: its helper's descriptor closed"
  if has_link "$iface"; then
    echo "!!!!  T6 the interface $iface is STILL PRESENT after its helper ended; removing it: ip link delete $iface"
    ip link delete "$iface" 2>&1 | sed 's/^/        /' || true
  fi
}

stop_follow() {
  [ "$started_follow" -eq 1 ] || return 0
  started_follow=0
  end "$(cat "$udir/follow.pid" 2>/dev/null || true)" "$(fact_of client_exe)" "$(id -u "$user")"
  [ -z "${follow_sudo:-}" ] || { kill "$follow_sudo" 2>/dev/null || true; wait "$follow_sudo" 2>/dev/null || true; }
}

# waitable <out> <command...>: the command in the background, its output to <out>, and a wait for
# it: bash runs a trap only between commands, and a wait is one a trapped signal ends at once
# (the cleanup then ends the command too)
fg_pid=0
waitable() {
  local out=$1 rc=0
  shift
  "$@" >"$out" 2>&1 </dev/null &
  fg_pid=$!
  wait "$fg_pid" || rc=$?
  fg_pid=0
  return "$rc"
}

cleanup_run() {
  set +e
  if [ "$fg_pid" -ne 0 ]; then kill "$fg_pid" 2>/dev/null; wait "$fg_pid" 2>/dev/null; fi
  teardown
  stop_follow
  rm -rf "$dir"
}

synthetic() { # T3.0: the helper's device, address and route; the facts the checks read
  local n=0 line existing addrs
  existing=$(ip -o route show table all root "$doc_net" 2>&1 || true)
  addrs=$(ip -o address show to "$doc_net" 2>&1 || true)
  if [ ! -c /dev/net/tun ]; then note "/dev/net/tun is missing"; return 1; fi
  if [ -n "$existing$addrs" ]; then
    note "this host already has routes or addresses inside $doc_net; the step adds none beside them and touches none:"
    printf '%s\n' "$existing" "$addrs" | sed '/^$/d; s/^/          /'
    return 1
  fi
  python3 -I -c "$py" helper "$lifetime" "${transport%:*}" "${transport##*:}" >"$dir/helper.log" 2>&1 </dev/null &
  helper_pid=$!
  until line=$(grep -E '^(ready|error)' "$dir/helper.log" 2>/dev/null); do
    if [ "$n" -ge 50 ] || ! kill -0 "$helper_pid" 2>/dev/null; then break; fi
    sleep 0.1; n=$((n + 1))
  done
  fact helper_pid "$helper_pid"
  fact helper_exe "$(readlink "/proc/$helper_pid/exe" 2>/dev/null || realpath "$(command -v python3)")"
  fact iface "snitcht$helper_pid"   # the helper's name for its device: T6 checks it is gone, made or not
  case "$line" in
    "ready snitcht$helper_pid") ;;
    *) note "helper: $(tail -c 400 "$dir/helper.log" 2>/dev/null)"; return 1 ;;
  esac
  fact inner_route "$(pyrun route "${inner%:*}")"
  fact transport_route "$(pyrun route "${transport%:*}")"
  note "helper python3 ($(fact_of helper_exe)) pid $helper_pid holds $(fact_of iface): $(ip -o address show dev "$(fact_of iface)" | awk '{print $4}' | tr '\n' ' ')"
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
  if command -v tailscale >/dev/null 2>&1; then
    "${as_user[@]}" timeout 10 tailscale status --json 2>/dev/null | pyrun tailscale >>"$dir/facts" || true
  else
    fact ts_state "no tailscale command"
  fi
  [ -z "$(fact_of ts_peer)" ] || fact ts_peer_route "$(pyrun route "$(fact_of ts_peer)")"
}

phase_run() {
  local rc=0 wrc=0 trc=0 dests out
  echo "== tunnel-check as root; the API read as $user through $sock; the synthetic tunnel in $doc_net"
  { [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(stat -c %u "$dir")" = 0 ] && [ -z "$(ls -A "$dir")" ]; } || { echo "-d: $dir is not an empty directory of root's" >&2; exit 2; }
  for tool in python3 ip sudo timeout; do command -v "$tool" >/dev/null 2>&1 || { echo "$tool is needed" >&2; exit 2; }; done
  trap cleanup_run EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  chmod 0755 "$dir"
  install -d -o "$user" -m 0700 "$udir"
  : >"$dir/facts"
  for k in transport dns stun inner; do fact "$k" "${!k}"; done
  fact list_file "$([ -e /etc/snitch/tunnels ] && echo yes || echo no)"
  fact client_exe "$(realpath "$(command -v python3)")"

  "${as_user[@]}" python3 -I -c "$py" follow "$sock" "$udir/events.jsonl" "$udir/follow.pid" "$lifetime" >"$dir/follow.log" 2>&1 </dev/null &
  follow_sudo=$! started_follow=1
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
    verdict 0 "T3.0 the synthetic tunnel" "$(fact_of iface) up with $tun_addr/32 and the route $doc_net, held by pid $helper_pid"
    dests="$inner"
    [ -z "$(fact_of ts_peer)" ] || dests="$dests $(fact_of ts_peer):9"
    # shellcheck disable=SC2086  # the destinations are words on purpose
    "${as_user[@]}" python3 -I -c "$py" client "$udir/client.pid" "$lifetime" $dests >"$dir/client.log" 2>&1 </dev/null &
    client_sudo=$! started_client=1
    n=0; until [ -s "$udir/client.pid" ] || [ "$n" -ge 50 ]; do sleep 0.1; n=$((n + 1)); done
    fact client_pid "$(cat "$udir/client.pid" 2>/dev/null || echo -1)"
    note "client python3 pid $(fact_of client_pid) (as $user): a UDP connect to each of $dests once a second"
    waitable "$dir/wait.log" "${as_user[@]}" python3 -I -c "$py" wait "$dir" "$sock" "$bound" || wrc=$?
    note "the read (bound $bound s): $(tr '\n' ' ' <"$dir/wait.log")"
  else
    fact setup failed
    verdict 1 "T3.0 the synthetic tunnel" "not set up (the lines above say why); T3 and T5 are skipped, T6 still checks the host"
    "${as_user[@]}" python3 -I -c "$py" scanned "$sock" "$udir/status-after.json" 0 >/dev/null || true
  fi
  [ "$wrc" -ne 3 ] || note "the API stopped answering during the read (the daemon ended?)"
  "${as_user[@]}" python3 -I -c "$py" snapshot "$sock" "$udir/snapshot.json" 2>&1 | sed 's/^/        /' || true
  pyrun check "$dir" T3T4 || failed=$((failed + $?))

  # T5: the terminal UI of this tree, read in a pseudo-terminal by tui-check.sh's harness
  if [ "$(fact_of setup)" = ok ]; then
    local via
    via=$(pyrun expect "$dir")
    waitable "$dir/tui.log" "${as_user[@]}" "$here/tui-check.sh" -api "$sock" --tunnel "$via,$transport,$inner" || trc=$?
    sed 's/^/        /' "$dir/tui.log"
    verdict "$([ "$trc" -eq 0 ] && echo 0 || echo 1)" "T5 the terminal UI marks both rows and v moves transport into the graph" "tui-check.sh --tunnel exit $trc"
  else
    echo "  skip  T5: no synthetic tunnel to show (T3.0)"
  fi

  teardown
  pyrun check "$dir" T6 || failed=$((failed + $?))
  stop_follow
  echo "tunnel-check: $failed failed checks"
  [ "$failed" -eq 0 ] || rc=1
  return "$rc"
}

phase_stop() { # the backstop of root-checks.sh's trap: whatever run left, and the directory
  [ -d "$dir" ] || return 0
  [ ! -L "$dir" ] && [ "$(stat -c %u "$dir")" = 0 ] || { echo "-d: $dir is not root's" >&2; return 2; }
  udir=$dir/u
  user=$(stat -c %U "$udir" 2>/dev/null || echo root)
  helper_pid=$(fact_of helper_pid)
  [ "$user" = root ] || started_client=1 started_follow=1
  teardown
  stop_follow
  rm -rf "$dir"
  echo "tunnel-check stop: what the run left is ended and $dir is removed"
}

phase_selftest() { # every case of the fixtures' cases file through the checks, against its verdict
  local name want facts before after events snap left rc bad=0 n=0 out tmp
  echo "== tunnel-check selftest: the recordings of $fixtures through the checks"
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
    out=$(pyrun check "$tmp" all 2>&1) && rc=0 || rc=$?
    if grep -q 'Traceback' <<<"$out" || ! grep -q '^  \(PASS\|FAIL\)  ' <<<"$out"; then
      echo "  BAD   $name: the checks crashed instead of giving a verdict"; bad=$((bad + 1))
    elif { [ "$rc" -eq 0 ] && [ "$want" = pass ]; } || { [ "$rc" -ge 1 ] && [ "$want" = fail ]; }; then
      echo "  ok    $name: expected $want, the checks say $want ($rc failed)"
    else
      echo "  BAD   $name: expected $want, the checks exited $rc"; bad=$((bad + 1))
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
