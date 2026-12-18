#!/bin/sh
# root-checks: the root-only gate checks, batched (c-hardening; the developer runs them, the
# pipeline cannot: they load BPF programs into this host's kernel). Run from your own user with
# sudo; paste the output where it is needed.
#
# usage: sudo scripts/root-checks.sh [--at <rev>] [--previous <rev|binary>] [repo-dir]
#   --at <rev>        test exactly that commit: a temporary detached worktree, removed afterwards
#   --previous <x>    the previous release for the event-loss comparison: a snitchd binary, or
#                     a revision built in a temporary worktree (default: the latest tag before
#                     the commit under test)
#   repo-dir          the checkout to test (default: the one this script lives in)
#
# What it does, and nothing else:
#   1. builds the daemon as you (not root), from the tree under test
#   2. DNS tap root tests: scripts/dns-progtest.sh (cgroup_skb programs; any kernel with BTF),
#      including the hostile-input corpus (TestDNSProgCorpus); then the tunnel root test
#      (desktop-split 5.1, `scripts/tunnel-check.sh gotest`): internal/tunnel's root-tagged test as
#      root, and every interface it made in the host namespace gone afterwards
#   3. only where `bpf` is in the active LSM list (the dev VM): first a bounded MONITOR-mode
#      run of the previous release under the client load (desktop-split 3.4: short-lived
#      python3 clients, each a UDP connect to a TEST-NET address and an exit; a UDP connect
#      sends no packet), its lost-event counter printed. Then a bounded MONITOR-mode run of the
#      built daemon for 180 s (run_s below) on a private socket, with scripts/api-check.sh
#      against it as you, the same client load (its lost-event counter printed and compared:
#      the rate must not be above the previous release's), scripts/tui-check.sh --trace (no row titled
#      unknown, a trace of at least three levels for the exited clients' row, in the API and on the
#      screen), then scripts/owners-check.sh (desktop-split 5.4): the owners iterator's first
#      load, and a loopback listener and a connection older than the daemon, both named with
#      their origin over the API, then `scripts/tunnel-check.sh run` (desktop-split increment 5):
#      the status's tunnels section, a synthetic tunnel in 198.51.100.0/24 (transport, inner and
#      unmarked flows, verdicts unchanged, the terminal UI's marks), the real Tailscale tunnel when
#      tailscaled holds tailscale0, and the synthetic interface gone afterwards (that step takes
#      about 30 to 40 s when it passes; its own bounds add up to about 150 s, reached only while
#      something it waits for does not come). A failed owners setup fails that step; the monitor
#      run goes on. Never enforce mode. If snitchd.service is active it is stopped for the runs
#      (that only detaches the programs: everything is allowed meanwhile) and started again after.
#      The kill switch is never written: its value is read at the start and on the way out and
#      both are printed, with a line when it changed during the run (left as it is: only the
#      operator sets or clears it, fail-safe 4). INT, TERM, HUP and PIPE (the
#      output's reader gone, as `| tee` is when the session drops) end the script after that
#      restore, which ignores further signals, bounds every command it waits on and needs no write
#      to succeed: it runs once, whole.
#      Nothing covers a SIGKILL of the script: the service then stays stopped until
#      `systemctl start snitchd` or, with the unit enabled at boot as the package does, a reboot.
# exit 0 every step that ran passed, 1 a step failed, 2 usage or not run through sudo
set -u
at="" repo="" previous=""
while [ $# -gt 0 ]; do
  case $1 in
    --at) [ $# -ge 2 ] || { echo "--at needs a revision"; exit 2; }; at=$2; shift ;;
    --previous) [ $# -ge 2 ] || { echo "--previous needs a revision or a snitchd binary"; exit 2; }; previous=$2; shift ;;
    -h|--help) sed -n '6,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "unknown option $1"; exit 2 ;;
    *) repo=$1 ;;
  esac
  shift
done
[ -n "$repo" ] || repo=$(cd "$(dirname "$0")/.." && pwd)
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 2; }
user=${SUDO_USER:-}
[ -n "$user" ] && [ "$user" != root ] || { echo "run via sudo from your own user"; exit 2; }
for tool in timeout python3; do command -v "$tool" >/dev/null 2>&1 || { echo "$tool is needed"; exit 2; }; done
case "$(stat -c %a /tmp)" in
  1777) ;;
  *) echo "/tmp is mode $(stat -c %a /tmp), not 1777; restore it first: sudo chmod 1777 /tmp"; exit 2 ;;
esac
# Signals: an interrupt, a TERM, a HUP (the operator's terminal or SSH/RDP session gone) or a PIPE
# (a write to output whose reader is gone, `| tee log` after the session dropped) ends the script,
# and its EXIT trap runs: first early (the worktree, the build), from step 3 on restore. Each
# starts by ignoring further signals, so a second Ctrl-C cannot cut restore short, and neither
# depends on a write succeeding: restore ends the run's daemons and starts the service again
# first, then reads the kill switch (it never writes it), with the tools' output captured, and
# sends all later output to /dev/null once a write has failed.
# (Until desktop-split's tunnel step restore was the INT and TERM trap itself and the script went
# on after it ran; HUP and PIPE ended it with no cleanup at all.)
# hold_signals/release_signals bracket a background start and the assignment of its pid: a signal
# in between is acted on once the pid is known, so the trap can end that child.
wt="" repo_main=$repo bin="" gotmp=""
# shellcheck disable=SC2329  # invoked through the trap
early() {
  trap '' INT TERM HUP PIPE
  exec >/dev/null 2>&1   # nothing here is worth a line, and no failed write may stop it
  [ -n "$bin" ] && rm -f "$bin"
  [ -n "$gotmp" ] && rm -rf "$gotmp"
  [ -n "$wt" ] && sudo -u "$user" git -C "$repo_main" worktree remove --force "$wt"
}
release_signals() {
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  trap 'exit 141' PIPE
  [ -z "${pending:-}" ] || exit "$pending"
}
hold_signals() {
  pending=""
  trap 'pending=130' INT
  trap 'pending=143' TERM
  trap 'pending=129' HUP
  trap 'pending=141' PIPE
}
trap early EXIT
release_signals
if [ -n "$at" ]; then
  wtd=$(sudo -u "$user" mktemp -d /tmp/root-checks.XXXXXX)
  sudo -u "$user" git -C "$repo" worktree add -q --detach "$wtd" "$at" || { rmdir "$wtd"; echo "no such revision: $at"; exit 2; }
  wt=$wtd
  repo=$wt
fi
cd "$repo" || exit 2
bin=$(sudo -u "$user" mktemp /tmp/snitchd-ch.XXXXXX)
# go's work directories for the root runs of go test (the DNS and tunnel root tests): in one of
# this run's, removed on every way out (a go killed by a signal leaves its own behind)
gotmp=$(mktemp -d /tmp/root-checks-go.XXXXXX) || exit 2
export GOTMPDIR="$gotmp"
# Keep both test daemons away from the service temporary rules and local edits.
mkdir "$gotmp/previous" "$gotmp/current" || exit 2
# The socket's own directory: snitchd sets it to 0755 (and refuses a shared one like /tmp).
sockdir=/run/snitch-check
sock=$sockdir/api.sock
status_file=/tmp/snitchd-ch.status
rc=0

echo "== host $(uname -r); lsm: $(cat /sys/kernel/security/lsm)"
echo "== tree $(sudo -u "$user" git rev-parse --short HEAD), $(sudo -u "$user" git status --porcelain | wc -l) uncommitted paths"

echo "== 1 build (as $user)"
if sudo -u "$user" -H sh -c "cd '$repo' && go build -o '$bin' ./cmd/snitchd"; then
  "$bin" -version
else
  echo "BUILD FAIL"; exit 1
fi

echo "== 2 DNS root tests"
if scripts/dns-progtest.sh; then echo "RESULT dns-progtest PASS"; else echo "RESULT dns-progtest FAIL"; rc=1; fi
tunnel="$repo/scripts/tunnel-check.sh"
# tunnel-check prints its own RESULT line on every exit it can trap (with what it skipped); here
# one only when it could not: a refusal (2), no script to run (126, 127) or a signal it cannot
# trap (SIGKILL and the like).
no_result() { case $1 in 2|126|127|131|132|134|136|137|139|141|142) return 0 ;; esac; return 1; }
"$tunnel" gotest; trc=$?
[ "$trc" -eq 0 ] || rc=1
no_result "$trc" && echo "RESULT tunnel-root-test FAIL: exit $trc (refused or killed; the lines above say why)"

if ! grep -qw bpf /sys/kernel/security/lsm; then
  echo "== 3 SKIPPED: bpf is not in the active LSM list here; run this script on the dev VM"
  echo "== done rc=$rc"; exit $rc
fi

echo "== 3 bounded monitor runs: previous release under load; this build + API, load, trace, owners, tunnel checks"
kill_map=/sys/fs/bpf/snitch/kill
# kill_state: the pinned kill switch as a number ("0", "1"), "absent" (no pin) or "unreadable: why";
# never a guess. `bpftool -j map lookup` prints the value as its bytes ("0x01" strings; plain
# numbers are accepted too) and, with BTF, also under "formatted": the formatted number wins,
# else the bytes are read little-endian; anything else is unreadable. The run never writes the
# kill switch (fail-safe 4: only the operator sets or clears it), and no daemon it starts does:
# each loads the pinned map as it is (cilium/ebpf PinByName) and only reads it.
kill_state() {
  [ -e "$kill_map" ] || { echo absent; return 0; }
  command -v bpftool >/dev/null 2>&1 || { echo "unreadable: no bpftool"; return 0; }
  timeout -k 2 10 bpftool -j map lookup pinned "$kill_map" key 0 0 0 0 2>&1 | python3 -I -c '
import json, sys
raw = sys.stdin.read()
try:
    obj = json.loads(raw)
    if isinstance(obj, list) and len(obj) == 1:
        obj = obj[0]
    v = (obj.get("formatted") or {}).get("value") if isinstance(obj.get("formatted"), dict) else None
    if not (isinstance(v, int) and not isinstance(v, bool)):
        b = [int(x, 16) if isinstance(x, str) else x for x in obj["value"]]
        assert len(b) == 4 and all(isinstance(x, int) and 0 <= x < 256 for x in b)
        v = int.from_bytes(bytes(b), "little")
    print(v)
except Exception:
    print("unreadable: " + (" ".join(raw.split())[:120] or "no reply from bpftool"))' 2>/dev/null || echo "unreadable: no reply"
}
kill_before=$(kill_state)
echo "kill switch at the start: $kill_before (this run never writes it)"
was_active=no
if systemctl is-active -q snitchd.service; then was_active=yes; fi
# The owners step (desktop-split 5.4): its state directory belongs to the invoking user, as the
# helper does; nothing of it is written by root.
owners="$repo/scripts/owners-check.sh"
odir=""
# The tunnel step (desktop-split increment 5): its state directory is root's; tunnel-check.sh ends
# what it started on every exit of its own, and its `stop` is the backstop in restore.
tdir=""
# The monitor run of the build under test, in seconds: what its steps need together when they
# pass (api-check, the load, the trace, owners up to 30 s, tunnel about 40 s), with room to spare;
# a step still running when the daemon ends fails on its API reads and says so.
run_s=180
# The client load (desktop-split 3.4): the same for both releases. Each client is python3 in an
# inner shell that does not exec it (the ": " after it), so above python3 the trace holds at
# least the inner shell, xargs and the sudo that started xargs. A UDP connect to a TEST-NET address
# sends no packet; the connect hook decides it as any other connect (monitor: allowed).
load_n=200 load_par=4 load_addr=192.0.2.99
clientdir="" prevbin="" prevtmp="" pwt="" ppid_d=""
psock=$sockdir/prev.sock
pstatus=/tmp/snitchd-ch-prev.status
# shellcheck disable=SC2329  # invoked through the trap
# ended <tenths> <pid>...: waits until each pid has ended (gone, or a zombie not yet reaped), for
# at most tenths/10 s in all
ended() {
  ended_n=$1; shift
  for ended_p in "$@"; do
    [ -n "$ended_p" ] || continue
    while [ "$ended_n" -gt 0 ] && kill -0 "$ended_p" 2>/dev/null &&
      [ "$(sed -n 's/^.*) \(.\) .*/\1/p' "/proc/$ended_p/stat" 2>/dev/null)" != Z ]; do
      sleep 0.1; ended_n=$((ended_n - 1))
    done
  done
}
# shellcheck disable=SC2329  # invoked through the trap
restore() {
  rst=$?
  trap '' INT TERM HUP PIPE
  # 1. Before any write (a write can fail on a closed pipe or a revoked terminal, or wait on a
  # stalled one): this run's daemons end, the service comes back, then the kill switch is read
  # (never written), each bounded, with the tools' output captured for the lines printed after.
  rmsg="" loud=""
  [ -n "${dpid:-}" ] && kill "$dpid" 2>/dev/null
  [ -n "$ppid_d" ] && kill "$ppid_d" 2>/dev/null
  ended 50 "${dpid:-}" "$ppid_d"
  if [ "$was_active" = yes ]; then
    # bounded: TERM after 60 s and, since restore's children inherit its ignored TERM, KILL 5 s
    # later; the output goes to a file, not a pipe, so nothing left holding it can stall restore
    rf=$(mktemp 2>/dev/null) || rf=/dev/null
    timeout -k 5 60 systemctl start snitchd.service >"$rf" 2>&1; rrc=$?
    rout=$(head -c 400 "$rf" 2>/dev/null | tr '\n' ' '); [ "$rf" = /dev/null ] || rm -f "$rf"
    if [ "$rrc" -eq 0 ]; then
      rmsg="; snitchd.service started again"
    elif [ "$rrc" -eq 124 ] || [ "$rrc" -eq 137 ]; then
      loud="!!!! snitchd.service is NOT confirmed running again: systemctl start did not return within 60 s. Run: sudo systemctl start snitchd; then: systemctl status snitchd"
    else
      loud="!!!! snitchd.service was NOT started again (systemctl start exit $rrc: $rout). Run: sudo systemctl start snitchd; then: systemctl status snitchd"
    fi
  fi
  # After the service is back: the kill switch is read, never written; whatever the operator
  # set during the run stays.
  kill_after=$(kill_state)
  case "${kill_before:-not read}|$kill_after" in
    unreadable*|*'|unreadable'*|'not read|'*) kmsg="the kill switch could not be compared: at the start ${kill_before:-not read}, now $kill_after; left as it is" ;;
    'absent|0') kmsg="kill switch 0: it was not pinned at the start, and a daemon started since pinned it fresh (0); left as it is" ;;
    *) if [ "$kill_before" = "$kill_after" ]; then kmsg="kill switch $kill_after, as at the start (never written by this run)"
       else kmsg="the kill switch changed during the run: it was $kill_before, it is $kill_after; left as it is"; fi ;;
  esac
  # Then the first write, the loud one if the service did not come back: if it fails, every
  # later line goes to /dev/null.
  if [ -n "$loud" ]; then
    echo "$loud" 2>/dev/null || exec >/dev/null 2>&1
  fi
  echo "== restore (exit $rst): this run's daemons ended$rmsg; $kmsg" 2>/dev/null || exec >/dev/null 2>&1
  # 2. tidying up: the steps' own leftovers, the run's files and worktrees
  [ -n "$odir" ] && [ -d "$odir" ] && sudo -u "$user" -H "$owners" stop -d "$odir"
  [ -n "$tdir" ] && [ -d "$tdir" ] && "$tunnel" stop -d "$tdir"
  rm -rf "$sockdir"
  rm -f "$bin" "$pstatus"
  [ -n "$gotmp" ] && rm -rf "$gotmp"
  [ -n "$prevtmp" ] && rm -f "$prevtmp"
  [ -n "$clientdir" ] && rm -rf "$clientdir"
  [ -n "$pwt" ] && [ -d "$pwt" ] && sudo -u "$user" git -C "$repo" worktree remove --force "$pwt"
  [ -n "$wt" ] && sudo -u "$user" git -C "$repo_main" worktree remove --force "$wt"
}
trap restore EXIT   # INT, TERM, HUP and PIPE exit (above), so restore runs once, on the way out

# counters <socket>: "<decisions> <event_lost> <version>" from the daemon's status, read as you;
# -1 for a counter the daemon does not serve. Exit 1 without a reply.
counters() {
  sudo -u "$user" python3 -I -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(5)
s.connect(sys.argv[1])
s.sendall(b"{\"type\":\"status\",\"id\":1}\n")
buf = b""
while b"\n" not in buf:
    chunk = s.recv(65536)
    if not chunk:
        break
    buf += chunk
st = json.loads(buf.split(b"\n", 1)[0]).get("status") or {}
c = ((st.get("counters") or {}).get("egress") or {}).get("counters") or {}
print(c.get("decisions", -1), c.get("event_lost", -1), st.get("version") or "-")' "$1" 2>/dev/null
}

# load <label> <socket>: the client load against the daemon on socket; prints one LOAD line and
# sets load_dec and load_lost (the decisions and lost events counted during the load; -1 when
# the daemon serves no such counter). Every client has exited when the load returns: xargs
# waits for each.
load() {
  load_dec=-1 load_lost=-1
  before=$(counters "$2") || { echo "LOAD $1: no status reply on $2"; return 1; }
  # shellcheck disable=SC2086  # three words, split on purpose
  set -- "$1" "$2" $before
  t0=$(date +%s%N)
  seq "$load_n" | sudo -u "$user" -H xargs -P "$load_par" -n 1 sh "$clientdir/client.sh" "$load_addr"
  ms=$(( ($(date +%s%N) - t0) / 1000000 ))
  sleep 1   # the counters are the kernel's: in when the connects returned; one second of slack
  after=$(counters "$2") || { echo "LOAD $1: no status reply on $2 after the load"; return 1; }
  # shellcheck disable=SC2086  # three words, split on purpose
  set -- "$1" "$2" "$3" "$4" "$5" $after
  if [ "$3" -ge 0 ] && [ "$6" -ge 0 ]; then load_dec=$(($6 - $3)); fi
  if [ "$4" -ge 0 ] && [ "$7" -ge 0 ]; then load_lost=$(($7 - $4)); fi
  d="+$load_dec ($3 -> $6)" l="+$load_lost ($4 -> $7)"
  [ "$load_dec" -ge 0 ] || d="not served"
  [ "$load_lost" -ge 0 ] || l="not served"
  echo "LOAD $1 (snitchd $5): $load_n short-lived clients ($load_par at a time) to $load_addr:9 udp in $ms ms, all exited; decisions $d, event_lost $l"
}

# The client script, written as you into a directory of yours.
clientdir=$(sudo -u "$user" mktemp -d /tmp/snitch-clients.XXXXXX) || { echo "RESULT event-loss FAIL: no client directory"; rc=1; }
# shellcheck disable=SC2016  # the client script's own words, expanded when it runs
[ -n "$clientdir" ] && printf '%s\n' \
  '# one short-lived client of root-checks.sh (desktop-split 3.4): python3 in an inner shell,' \
  '# a UDP connect to $1 port 9 (no packet is sent), then the exit' \
  'sh -c '"'"'python3 -I -c "import socket, sys; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).connect((sys.argv[1], 9))" "$1" 2>/dev/null; :'"'"' sh "$1"' \
  | sudo -u "$user" sh -c 'cat >"$1"' sh "$clientdir/client.sh"

[ "$was_active" = yes ] && { echo "stopping snitchd.service for the runs"; systemctl stop snitchd.service; }

# The previous release: a binary as given, else a revision built as you in a worktree.
prev_dec=-1 prev_lost=-1
if [ -n "$previous" ] && [ -f "$previous" ] && [ -x "$previous" ]; then
  prevbin=$previous
else
  prev_rev=${previous:-$(sudo -u "$user" git -C "$repo" describe --tags --abbrev=0 HEAD^ 2>/dev/null)}
  if [ -n "$prev_rev" ] && pwt=$(sudo -u "$user" mktemp -d /tmp/root-checks-prev.XXXXXX) &&
    sudo -u "$user" git -C "$repo" worktree add -q --detach "$pwt" "$prev_rev" &&
    prevtmp=$(sudo -u "$user" mktemp /tmp/snitchd-prev.XXXXXX) &&
    sudo -u "$user" -H sh -c "cd '$pwt' && go build -o '$prevtmp' ./cmd/snitchd"; then
    prevbin=$prevtmp
  else
    echo "previous release: no build of '${prev_rev:-no tag before HEAD}'"
  fi
  [ -n "$pwt" ] && [ -d "$pwt" ] && sudo -u "$user" git -C "$repo" worktree remove --force "$pwt"
  pwt=""
fi
if [ -n "$prevbin" ] && [ -n "$clientdir" ]; then
  echo "== 3a previous release $("$prevbin" -version 2>/dev/null || echo "$prevbin"): bounded monitor run under the client load"
  hold_signals
  "$prevbin" -state-dir "$gotmp/previous" -overlay "$gotmp/previous/local.toml" -mode monitor -duration 40s -api "$psock" -status "$pstatus" &
  ppid_d=$!
  release_signals
  i=0; while [ ! -S "$psock" ] && [ $i -lt 50 ]; do sleep 0.2; i=$((i+1)); done
  if [ -S "$psock" ]; then
    load previous "$psock" && prev_dec=$load_dec prev_lost=$load_lost
  else
    echo "LOAD previous: no API socket"
  fi
  kill "$ppid_d" 2>/dev/null; wait "$ppid_d"; echo "previous release run ended (exit $?)"; ppid_d=""
  rm -f "$psock"
fi

# Before the daemon starts, the helper opens its listener and a connection the daemon will
# never see connect. A failed setup fails the owners step (rc 1) and the monitor run goes on.
owners_on=no
if odir=$(sudo -u "$user" mktemp -d /tmp/snitch-owners.XXXXXX) && [ -n "$odir" ] && sudo -u "$user" -H "$owners" setup -d "$odir"; then
  owners_on=yes
else
  echo "RESULT owners-check FAIL: setup failed (the monitor run goes on without the owners step)"; rc=1
fi
hold_signals
"$bin" -state-dir "$gotmp/current" -overlay "$gotmp/current/local.toml" -mode monitor -duration "${run_s}s" -api "$sock" -status "$status_file" &
dpid=$!
release_signals
i=0; while [ ! -S "$sock" ] && [ $i -lt 50 ]; do sleep 0.2; i=$((i+1)); done
[ -S "$sock" ] || { echo "RESULT monitor-run FAIL: no API socket"; exit 1; }
echo "RESULT monitor-run started (pid $dpid)"
if sudo -u "$user" -H "$repo/scripts/api-check.sh" -s "$sock"; then echo "RESULT api-check PASS"; else echo "RESULT api-check FAIL"; rc=1; fi
# The client load on this build, then the screen over its rows (desktop-split 3.4).
this_dec=-1 this_lost=-1
if [ -n "$clientdir" ]; then
  load this "$sock" && this_dec=$load_dec this_lost=$load_lost
  if sudo -u "$user" -H "$repo/scripts/tui-check.sh" -api "$sock" --trace "$load_addr"; then echo "RESULT trace-check PASS"; else echo "RESULT trace-check FAIL"; rc=1; fi
fi
# The lost-event rate under the same load: this build's must not be above the previous
# release's (lost / decisions, compared by cross-multiplication).
if [ "$prev_dec" -gt 0 ] && [ "$prev_lost" -ge 0 ] && [ "$this_dec" -gt 0 ] && [ "$this_lost" -ge 0 ]; then
  if [ $((this_lost * prev_dec)) -le $((prev_lost * this_dec)) ]; then
    echo "RESULT event-loss PASS: this build lost $this_lost of $this_dec events, the previous release $prev_lost of $prev_dec"
  else
    echo "RESULT event-loss FAIL: this build lost $this_lost of $this_dec events, above the previous release's $prev_lost of $prev_dec"; rc=1
  fi
else
  echo "RESULT event-loss FAIL: no comparison (previous: decisions $prev_dec, event_lost $prev_lost; this build: decisions $this_dec, event_lost $this_lost; -1 = not measured)"; rc=1
fi
if [ "$owners_on" = yes ]; then
  if sudo -u "$user" -H "$owners" assert -d "$odir" -s "$sock"; then echo "RESULT owners-check PASS"; else echo "RESULT owners-check FAIL"; rc=1; fi
fi
# The tunnel step, monitor mode as everything here: run as root (it holds a tun device), the API
# read as you; it ends its processes and its interface itself, the trap's `stop` is the backstop.
# It prints its own RESULT line, which names every part it skipped or did not assert and why.
if tdir=$(mktemp -d /tmp/snitch-tunnel.XXXXXX); then
  "$tunnel" run -d "$tdir" -s "$sock" -u "$user"; trc=$?
  [ "$trc" -eq 0 ] || rc=1
  no_result "$trc" && echo "RESULT tunnel-check FAIL: exit $trc (refused or killed; the lines above say why)"
else
  echo "RESULT tunnel-check FAIL: no state directory"; rc=1
fi
printf '%s\n' '{"type":"status","id":1}' | sudo -u "$user" python3 -c '
import socket,sys
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.stdin.buffer.read()); s.settimeout(2)
print("STATUS", s.recv(65536).decode().strip())' "$sock" || true
wait "$dpid"; drc=$?; dpid=""
echo "RESULT monitor-run exit $drc (0 = ended on its own after -duration)"
[ $drc -eq 0 ] || rc=1
echo "== done rc=$rc"
exit $rc
