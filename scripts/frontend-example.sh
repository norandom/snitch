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
