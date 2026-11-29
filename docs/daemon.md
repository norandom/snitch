# `snitchd`: the daemon

`snitchd` decides at `connect()` and unconnected `sendmsg()` in the kernel (BPF LSM),
keyed by the program's executable and the destination. Rules from a file, learning mode,
bounded enforce. Needs Linux >= 6.12 with the `bpf` LSM active.

This file is the operator's reference: running the daemon by hand, the rules file, the
fail-safes, rules by name, the systemd units, the trial verbs and the API. For the install
steps see the [README](../README.md#install); for the user binary see [tui.md](tui.md) and
[tray.md](tray.md).

## Run it by hand

```sh
go build -o /tmp/snitchd ./cmd/snitchd
sudo /tmp/snitchd -rules examples/rules.toml -duration 60s           # monitor: report, deny by rule only
sudo /tmp/snitchd -learn -learned /tmp/learned.toml -duration 60s    # learn: write what connected, as rules
sudo scripts/enforce-test.sh --check-only                            # the enforce test's safe phase
```

`snitchd -version` prints the release tag (`dev` for a plain `go build`), and
`snitchd check -rules FILE` validates a rules file without root.

## Rules

[`examples/rules.toml`](../examples/rules.toml) explains every field and the precedence.
Programs are paths or globs, resolved to the executable's identity; rules are program (or
`any`), address/prefix or name, proto, port, allow or deny (names are allow only). The file is
reloaded within 5 s of a change, executables are checked every 10 s, `SIGHUP` reloads at once;
a broken file keeps the previous rules.

## Fail-safes

Fail-safes live in the kernel program, not in rules: the local network is always allowed,
a stale heartbeat (daemon gone) allows everything, and the kill switch
`bpftool map update pinned /sys/fs/bpf/snitch/kill key 0 0 0 0 value 1 0 0 0` allows
everything until cleared (`value 0 0 0 0`). [`scripts/fail-open.sh`](../scripts/fail-open.sh)
does all of it from a console.

Enforce (deny by default) runs only bounded: `-mode enforce -duration …` through
`scripts/enforce-test.sh`, which resets everything in a trap, or as a [trial](#trial).

The kernel programs carry runtime contracts that fail open and count their violations, and
the daemon serves those counters in `status` (a non-zero contract counter means a bug, report
it). See [c-hardening.md](c-hardening.md).

## Kernel hook

`snitchd`'s BPF LSM hooks only run when `bpf` is in the kernel's active LSM list
(`/sys/kernel/security/lsm`). At startup, after attaching its programs and before printing the
`snitchd <version>: mode ...` startup line, `snitchd` probes the active list (and, when `bpf`
is absent, the kernel build configuration and GRUB configuration) and logs one `snitchd:` line:

| state | logged sentence |
|---|---|
| active | `kernel hook active` |
| inactive, reboot pending | `kernel hook inactive: reboot to activate it; until then connections are neither seen nor blocked` |
| inactive, boot not configured | `kernel hook inactive: bpf is not in the kernel's LSM list and the next boot is not configured for it; connections are neither seen nor blocked` |
| inactive, unsupported kernel | `kernel hook unavailable: this kernel is built without BPF LSM support, so no reboot can activate it; connections are neither seen nor blocked` |
| unknown (LSM list unreadable) | `kernel hook not checked: the kernel's LSM list could not be read` |

When the hook is inactive or unknown, `snitchd` keeps running and keeps serving its API, DNS
tap and byte counters; it never denies a connection, changes the mode, touches the kill switch
or alters any recorded trial or kept-enforce file because of the hook state. On `status` reads
over the API, the cached probe refreshes every 30 s so `pending` updates after a package
install or `update-grub`.

## Names

A rule such as `program = "gh", to = "github.com", verdict = "allow"` allows
addresses learned for that name and its subdomains from this host's plain UDP DNS answers
(port 53, configured resolvers). The cache is host-wide: any matching name can allow a shared
CDN address for the rule's program. TCP 53, DoH, DoT and `/etc/hosts` supply no names; see
`examples/rules.toml` for the bounds and semantics. Egress decisions only: the DNS tap reads
answers to this host's own sockets, alters nothing, and can only add allow entries.
`-dns` defaults to true; `-dns=false` turns the tap off. Startup logs `dns tap on: N resolvers`
or `dns tap off: <reason>`. Events show names as `-> 1.1.1.1:443 (www.example.org)`;
`snitchd status` shows `dns: on seen N ignored N cache N names N compiled N` or
`dns: off: <reason>`.

## Owners

Bytes the daemon sees on a socket it never saw connect (a connection that existed before it
started, or one a peer opened and this host answers) are parked until the socket's owner is
looked up. While any cookie is parked, at most every 10 s, the daemon reads the host's socket
table, walks the kernel's socket-owner iterator (`bpf/owners.bpf.c`, a separate read-only
object loaded and attached at start; not pinned, so it dies with the daemon) and binds each
parked socket to its owner: a configured program by its name, any other by its executable path
(program `unknown` on the wire, with the path). A cookie two lookups do not find goes to the
`unknown` row with `origin: "unresolved"`, which the clients label `unidentified`, and is
counted as `owner_miss`.

`inbound` is told from `earlier` from the host's own socket table, read at each lookup: an
established TCP socket whose local port is one some socket listens on is the reply side of a
connection a peer opened (`inbound`); every other socket the iterator finds existed before the
daemon started (`earlier`). The table comes over netlink (`NETLINK_SOCK_DIAG`, a dump of the
established and listening TCP sockets of IPv4 and IPv6; a socket in any other state is
`earlier` by that definition and is not asked for): a socket's cookie is not its inode, so
`/proc/net/tcp` cannot be joined to it, and a process that both accepts and connects cannot be
asked through its pid; the
kernel's socket diagnostics carry the same cookie the bytes are counted under, the state and
the local port. The daemon only reads which sockets exist; nothing here decides on a connection
or a packet. A dump that fails skips the lookup: one line per streak, and the parked cookies
wait for the next one, never labelled on a guess.

The iterator is optional. A load failure is one `owners iterator unavailable: <reason>` line at
start; `snitchd status` then shows `owners: miss N since <time>; iterator unavailable:
<reason>`, the status reply's `counters.owners` says `available` false with the reason, and the
lookups still run without it (each finds nothing), so parked bytes become `unidentified` after
two of them instead of piling up. A loaded iterator shows `iterator loaded`, and
`counters.owners` carries `runs` and `bound`. Without byte counting nothing is parked, and the
line and the section are absent. The `owners:` line comes after `dns:` and before `version:`.

## Service

`systemd/snitchd.service` runs the daemon as root from boot with the default rules
file (`/etc/snitch/rules.toml`), restarts it on failure and never passes `-mode`: the daemon
starts in monitor mode with the DNS tap on by default and follows the trial and kept-enforce
files under `/var/lib/snitch`.
`systemd/snitchd-trial-boot.service` is a oneshot ordered before it that runs
`snitchd end -at-boot`, so a trial that was open at shutdown is gone before anything can
enforce. The runtime directory `/run/snitch` is 0755 so that the API socket in it is
reachable by every local user (the status file there stays 0600, the daemon's own); the
operator file `/etc/snitch/operator` names the one user besides root who may write over the
[API](#api).

The deb enables both units at boot on a fresh install (and on an upgrade from before 1.2.0;
later upgrades keep an operator's disable), never starts a stopped one, restarts a running
`snitchd.service` on upgrade, and stops and disables both on removal (see
[ci-debs.md](ci-debs.md)). The `snitchd`
task of the [hyperland-forky-worker-vm](https://github.com/norandom/hyperland-forky-worker-vm)
repo deploys the binary (a release asset, pinned by version and sha256), the two units and the
operator file with the desktop user; that repo carries a copy of the two unit files, marked as
copies of these. By hand, without the deb, it would be:

```sh
sudo install -m 755 /tmp/snitchd /usr/local/sbin/snitchd
sudo install -m 644 systemd/snitchd.service systemd/snitchd-trial-boot.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now snitchd-trial-boot.service snitchd.service
sudo scripts/setup.sh                                                  # names who may write over the API
```

[`scripts/setup.sh`](../scripts/setup.sh) creates `/etc/snitch` (0755) and the operator file
(root-owned, 0644) naming the user who ran `sudo`; it refuses to replace another operator
without `--force`.

## Trial

With the service running (any daemon started without `-mode`), `sudo snitchd trial
10m` turns deny-by-default on for a bounded time (default 10 min, 1 to 60; verb flags such as
`-extend` go before the duration) and prints the deadline; `-extend` restarts the 60 minute
cap from now. `snitchd status` shows one line per fact with stable keys (`daemon:`, `mode:`,
`trial:`, `kept:`, `kill:`, `hook:`, `learning:`, `rules:`, `status:`, `dns:`, `owners:`,
`version:`; exit 1 when the daemon is not running, 0 otherwise — including when the hook is
inactive). The
`hook:` line follows `kill:` with the sentence from [Kernel hook](#kernel-hook), or
`kernel hook inactive: connections are neither seen nor blocked; run as root to see whether a reboot is pending`
when run without root while inactive. `snitchd trial` and `snitchd keep` (and their
API equivalents) refuse before any check or write when the kernel hook is inactive, answering
`refused: <sentence>` and changing nothing; `active` and `unknown` accept trials and keeps as
before, and `snitchd end` and `snitchd unkeep` work in every hook state. `snitchd end` ends a
trial early; `snitchd keep`, only during a trial, makes enforce stay and prints the way back;
`snitchd unkeep` takes it back. The daemon follows the two files under `/var/lib/snitch` and
ends a trial itself at its deadline; a reboot ends an open trial (the boot oneshot above, and
the daemon checks the boot id itself). A kept enforce is the one exception, and it is a plain
file: `rm /var/lib/snitch/enforce` from a console removes it, and the kill switch
(`scripts/fail-open.sh`) overrides it meanwhile. `scripts/enforce-test.sh` runs the whole flow
as its phase 3 (`--skip-trial` leaves it out). On a deployed host,
`sudo scripts/deploy-check.sh` checks the service read-only (active, version, status, a rule
event and a monitor event in the journal) and `--trial` adds a prompted two-minute trial with a
trap that ends it.

## API

The daemon listens on `/run/snitch/api.sock` (`-api`; `-api ""` turns it off), JSON
lines in both directions: one request per line with an `id`, one reply or error with the same
`id`, and for subscribers the kernel's decisions as events (deduplicated within 10 s), a
summary of the changed connection-table rows every 2 s with bytes sent per socket, and a
`state` line on every mode, trial or rules change. Every local user reads (status, rules,
programs, learned, the table over a window of 15m to 7d); root and the user named in
`/etc/snitch/operator` also write: the four trial verbs, and rules added to or removed from
the overlay `/etc/snitch/rules.d/local.toml`, which is merged over the deployed file with
precedence. [`examples/api.md`](../examples/api.md) is the schema, with one example per
message type, the limits and the client one-liners; `scripts/api-check.sh`, run as the desktop
user, proves it against the running service.

Writes are authorised by the caller's uid alone today; hardening them is the planned
`write-gate` follow-up (see [tui.md](tui.md#limits)).
