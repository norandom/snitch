# `snitchd`: the daemon

`snitchd` decides at `connect()` and unconnected `sendmsg()` in the kernel (BPF LSM),
keyed by the program's executable and the destination. Rules from a file, learning mode,
bounded enforce. Needs Linux >= 6.12 with the `bpf` LSM active.

This file is the operator's reference: running the daemon by hand, the rules file, the
fail-safes, rules by name, socket owners, tunnels, the systemd units, the trial verbs and the
API. For the install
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

### Temporary answers

The daemon stores timed answers in `temporary.json` in the state directory
(default `/var/lib/snitch`), separate from the permanent overlay. The file is
root-owned, mode 0600. A restart preserves the absolute UTC deadlines.
The daemon discards expired entries before startup and checks deadlines
every two seconds while running. Wall clock corrections can affect expiry.
An unreadable or corrupt store is set aside when possible and logged.
If the temporary layer conflicts with a new rule file, permanent rules
still load. See [the API reference](../examples/api.md) for replacement,
overlap and removal behaviour.

When running a separate test daemon, give it its own `-state-dir` and
`-overlay` so it cannot change the service's saved answers.

## Program identity

A program is matched by its executable's identity: the device number of the filesystem's
superblock and the file's inode number, the pair the kernel program reads from the running
process. Two different files can have the same pair:

- **btrfs**: all subvolumes of one btrfs filesystem share the device, each numbers its inodes
  anew, and an unprivileged user can create a subvolume in a directory they can write to.
- **overlayfs** whose layers are on several filesystems, mounted with `xino=off`: files of two
  layers keep their own inode numbers under the overlay's one device (the kernel's
  `Documentation/filesystems/overlayfs.rst`, "Inode properties"). An overlay nested over such
  an overlay shows two files with one inode number too.
- **a reused inode number**: a deleted executable's number can be given to a new file on the
  same filesystem, until the next resolution (every 10 s) sees the change.

So where a configured executable is on such a filesystem, a local user who can write
somewhere on that filesystem can make another binary pass as that program and get its rules.
This was worked out from the kernel source and the project's code; it has not been
demonstrated end to end. Making the subvolume part of the identity is tracked as
`identity-subvolume`.

`snitchd check` prints a warning on stderr for each program and exposed filesystem (ten such
entries at most, then a count of the rest), after the summary. The daemon logs the same lines
at startup and again when a reload of the rules changes them, and logs that the warning no longer applies when
it is gone. `snitchd status` prints the current lines as `identity:` lines, and the API's
status carries them as `identity` ([api.md](../examples/api.md)). The exit status of `check` does not change, verdicts do not change, and the daemon
keeps running. For a host with `/` and `/home` as subvolumes of one btrfs filesystem:

```
snitchd check: warning: curl: on btrfs at /, /home: another file can carry this program's identity (btrfs subvolumes share one device and each numbers its inodes anew)
snitchd check: warning: a local user who can write somewhere on these filesystems can make another binary pass as these programs and get their rules (worked out from the kernel source, not demonstrated end to end); verdicts are unchanged and the daemon keeps running; keep user-writable space off these filesystems (docs/daemon.md, "Program identity"; tracked as identity-subvolume)
```

"may" instead of "can" means the mount table cannot tell. That is an overlay whose layers are
on several filesystems with `xino=on`, `xino=auto` or no `xino` shown (the kernel's built-in
default, which the table does not show), or one with a layer on btrfs or on another overlay,
or one whose layers are not in this mount namespace or are given as relative paths (container
runtimes do this).

Not detected: bcachefs (its subvolumes and snapshots share one superblock; not examined),
fuse-overlayfs and other FUSE mounts a user owns, and a reused inode number. ZFS datasets each
have their own superblock and are believed not to be exposed. When the mount table cannot be
read, or has a row longer than 1 MiB, or the check runs past its budget of one second (looked
at between steps), a note says the check was skipped or stopped, and nothing is said about the
programs.

What to do today: keep space that other users can write to (home directories, `/tmp`,
`/var/tmp`, which is world-writable on almost every btrfs root, and anything they can create
subvolumes in) off the filesystem that holds the configured executables, or keep those
executables on a filesystem such as ext4 or xfs. Where `/` and `/home` are on one btrfs
filesystem, with the world-writable `/var/tmp` on it (Fedora's default: the subvolumes `root`
and `home`; openSUSE's default: `/home` unless it has its own partition), that means moving
these directories to another filesystem (repartitioning); short of that, on such a host, rules
cannot be relied on against local users until `identity-subvolume` is fixed.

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

## Tunnels

Traffic through Tailscale, WireGuard or OpenVPN shows up twice: the application's connection to
an address inside the tunnel, and the tunnel daemon's encrypted packets to its peer. The daemon
labels both on its events and on the table rows they make, so the clients can count the
traffic once. The label
is for counting only: it is attached after the kernel's verdict, no rule, verdict or mode reads
it, and a rule applies to tunnel traffic as to any other connection. The classification runs
with the [API](#api) (`-api ""` turns both off).

### Classes

- `transport`: a carrier's encrypted traffic to its peer. A carrier is a process that holds a
  tun device (`tailscaled`, `wireguard-go`, `boringtun`, `openvpn` in tun mode), or any process
  of a program named in the list file below. Only its UDP to a global unicast address outside
  the local network counts, and not on port 53 (DNS) or 3478 (STUN); its TCP counts only for a
  program the list marks `tcp`. Everything else a carrier sends (DNS, STUN, its control plane and
  updates over TCP unless listed `tcp`, the local network) is ordinary.
- `inner`: another process's flow whose route leaves through a tunnel interface, that is a
  layer-3 tun device (not a tap) or a kernel WireGuard device. The event and the row also carry
  the interface (`tunnelVia`). A carrier's own flows are never inner: Tailscale and wg-quick
  send them past the tunnel by a socket mark the daemon's route lookup does not see. The label
  follows the route an unmarked socket would get, so a socket bound to the physical interface is
  labelled inner while its packets leave in clear (see the limits).
- ordinary: everything else, and everything the daemon is unsure of.

A row has the class of its most recent event. Bytes are counted per socket and go to the row of
the socket's most recent event, so a row's whole byte total counts under its current class.

### Recognised without configuration

Run as root (the service does), the daemon recognises a process that holds a tun device in its
own network namespace, and the tun and WireGuard interfaces of that namespace. Tailscale
in its default mode, `wireguard-go`, `boringtun` and OpenVPN in tun mode over UDP need no
configuration. Recognising a tun holder needs `CAP_SYS_PTRACE` and `CAP_NET_ADMIN` and a Yama
`ptrace_scope` below 3; `holders` says `capabilities present` when the daemon has them and why
not otherwise. Having them does not prove the check works (AppArmor or seccomp can refuse it):
a tun interface the scan found no holder for is listed as an observation, which is also what a
container's VPN or a persistent device nobody holds looks like.

### The list file

`/etc/snitch/tunnels` names further carriers, one program per line: an absolute path, or the
base name of the executable, optionally followed by ` tcp` to make the program's TCP to a peer
transport as well. Blank lines and lines starting with `#` are ignored.

```text
# Tailscale with userspace networking (tailscaled --tun=userspace-networking) holds no tun
# device, so it is a carrier only when listed. Applications reach the tailnet through its
# proxy on this host, so there is no inner flow to mark; its transport is marked.
/usr/sbin/tailscaled

# OpenVPN over TCP (proto tcp-client): its TCP to the server is the transport.
openvpn tcp
```

The file follows the operator file's rule: a regular file owned by root that neither group nor
others can write. A missing file is no list and no problem. A file that breaks the rule, cannot
be read or is larger than 64 KiB lists nothing and shows one problem; a line that does not parse
lists nothing and shows a problem naming its line number (never its text), up to eight such
lines and a count of the rest; at most 256 programs are kept. A name entry matches only an
executable file owned by root, with one link, writable by neither group nor others, on a mount
without `nosuid`; a path entry matches the file at that path, reached without a symbolic link.
Either matches only when the running process's executable is that file, and then every process
of that executable is a carrier, whoever runs it. The file is checked every 2 s (presence,
inode, size, modification time, owner, mode); after a change the next scan reloads it, and that
scan starts at once unless one is still running.

### When the facts change, and what they cost

The process scan runs when the daemon starts, every 10 s and when the list file changes; the
interface read runs when the daemon starts, every 10 s and at the next 2 s check after a route,
rule or link change. Both run beside the event pump, never on it, one of each at a time: a scan
or read that hangs holds only its own goroutine, and the status says how long it has been
running. Until the
first scan has finished nothing is marked. While newer scans stop early or fail, the last
complete scan stays in use until 60 s after it started; after that the newest scan is used, and
once the newest scan is 60 s old (scans keep hanging) nothing is marked until one finishes.

On the event pump each event costs a lookup of the scan's carriers and, while a tunnel interface
exists, the route answer for its destination: a cached answer (a map lookup and one
non-blocking read of the route watcher; 0.66 us measured in review), kept 30 s per address and
emptied on any route, rule or link change, or on a miss one route lookup from the kernel (about
20 us). An inner flow asks twice, for its class and for its interface. Misses beyond 64 a second
answer not inner and are not kept (`overBudget`). A lookup that takes longer than 20 ms answers
not inner and is not waited for, no other lookup starts while it is still running, and in each
one-second window the pump spends at most 50 ms on lookups plus the one that crosses that line
(`slow`); such an answer is kept for 30 s like any other. A lookup that has run longer than 1 s
is listed among the problems with how long it has run.

### What `snitchd status` shows

One `tunnels:` line with the facts, then one line for the kernel WireGuard note and one per
problem. A host with Tailscale:

```text
tunnels:   carriers /usr/sbin/tailscaled; held tailscale0; interfaces tailscale0; holders capabilities present; scanned 2026-12-05T10:00:00Z
```

A host with no tunnel, and a daemon run without root, which recognises no tun holder:

```text
tunnels:   carriers none; held none; interfaces none; holders capabilities present; scanned 2026-12-05T10:00:00Z
tunnels:   carriers none; held none; interfaces tailscale0; holders not checked: the daemon lacks CAP_SYS_PTRACE and CAP_NET_ADMIN; only listed programs are carriers; scanned 2026-12-05T10:00:00Z
tunnels:   problem: tun interface tailscale0 has no recognised holder (another network namespace, a persistent device, or a refused check); its holder's traffic counts as ordinary unless the holder is listed
```

`partial`, `over budget N` and `slow N` are appended when they apply. The status reply carries
the same facts as `tunnels` ([reference](../examples/api.md#status)). Problems are observations
of the newest scan and interface read: a problem about a listed program that is running comes
and goes with that program.

### Limits

Labels that can mislead:

- The `inner` label follows the route an unmarked socket of the daemon's user would get. It is
  wrong for sockets that pick their own way out: `SO_BINDTODEVICE`, `IP_UNICAST_IF`,
  `IP_PKTINFO`, a multicast interface, a socket mark, rules by user id range, and multipath
  routes. A socket bound to the physical interface is labelled inner while its packets leave in
  clear.
- `inner` says where the route leads, not that a tunnel daemon carries the traffic on. The
  process holding a tun device can route IPv6 prefixes into it with router advertisements, so
  traffic to those prefixes is inner whoever reads the device. Clients show the interface
  beside the mark for this reason.
- With an exit node the route to every public address leads into the tunnel, so applications'
  flows to the internet are inner.
- A carrier the scan did not recognise (an unprivileged daemon, a scan that stopped early) can
  have its own flows labelled inner. A carrier whose traffic enters another tunnel is ordinary.
- One socket can carry transport and ordinary traffic: Tailscale sends its packets to peers and
  its STUN probes to port 3478 from one UDP socket, and also its packets to peers on the local
  network, which are ordinary. Its bytes go to the row of its most recent event, so transport
  bytes can land on the STUN or LAN row and the reverse; with several peers on one socket, the
  bytes of all of them go to whichever peer's row had the latest event.
- A row of a program the rules file does not name is keyed by the executable's identity as the
  kernel reported it (`exe` on the wire: the device of its filesystem and its inode number)
  besides its path and destination. A user who mounts their own binary over an unnamed carrier's
  path in a private mount namespace, so that the kernel reports the carrier's path, gets rows of
  their own beside the carrier's as long as their file's identity is not the carrier's: their
  events change neither its class nor its counts, and their bytes count on their own rows, under
  the class of their own events. The terminal UI lists both rows under the carrier's path,
  numbered; the number only tells them apart, and the detail pane shows each one's `exe` where
  it fits. Rows are still shared in at least these cases:
  - Processes of one executable file that report one path share its rows: a user running the
    carrier's own file, which the list file's limits below name for listed programs.
  - A configured program's rows are keyed by its name and path, so the executables the rules
    file joins under one name share them.
  - Two files with one identity share their rows. The identity is the one the daemon already
    matches the rules file's executables by. It differs for two files of one ordinary filesystem
    that exist at the same time, and for files on two filesystems of different devices; it is
    the same for two files in these cases. The subvolumes of one btrfs filesystem share its
    device and each numbers its inodes anew, so a user who can create a subvolume (btrfs lets a
    user do so in a directory they can write to), or who writes to another subvolume of the same
    filesystem whose inode numbers have not yet passed the carrier's (`@home` beside `@`), can
    create files until one has the carrier's inode number, write their binary into it and run
    it: their rows are the carrier's again, without any mount. An overlayfs whose layers lie on
    different filesystems, mounted without `xino`, can show one identity for two of its files. A
    deleted file's inode number can be given to a later file.

  The tray's questions about such a user's events, the learned rules and the rules written from
  their rows name the path, and the daemon resolves a rule's path in its own mount namespace:
  such a rule applies to the file at that path there (the carrier's), not to the user's binary.
- Tun holders are recognised by process id. A holder that exits stays a carrier for its id until
  the next scan, or for up to 60 s while scans are cut short; a process of the same executable
  that is given that id meanwhile is labelled transport.
- A route lookup over the budget answers not inner for that event; one cut short or refused
  for time answers not inner for 30 s.

Traffic snitch does not see or does not recognise:

- Kernel WireGuard (wg-quick with the kernel module) holds no tun device and is never a carrier.
  The kernel sends its encrypted packets itself, not through a program's socket call, so the
  hooks are not expected to see them (read from the kernel source, not tested on a host): its
  transport is not counted at all, and flows routed into it are inner, so the traffic counts
  once. The status shows a note while such an interface exists.
- OpenVPN with data channel offload (DCO) holds no tun device and its interface is not one of
  the tunnel kinds: it is not a carrier unless listed, and flows into it are not inner. OpenVPN
  in tap mode is not a tunnel here either.
- Containers and other namespaces: a carrier whose tun device lives in another network namespace
  (a container's own VPN), and processes in another mount namespace, are ordinary, so their
  traffic still counts twice. Flows from other network namespaces are classified by the
  daemon's own routes.
- A daemon without root, or under Yama `ptrace_scope` 3, recognises no tun holder; recognising
  OpenVPN after it dropped privileges (`--user`) needs `CAP_SYS_PTRACE`. Then only listed
  programs are carriers; `holders` says so.
- Tailscale with userspace networking is a carrier only when listed. Its DERP relay runs over
  TCP 443 and is ordinary unless the line says `tcp`, which also marks its control plane (also
  TCP 443) as transport.
- Ports 53 and 3478 are never transport, and a peer on the local network is ordinary.
- Bytes of a carrier's socket the daemon saw no event for (connected before the daemon started)
  go to the carrier's `earlier` row, which carries no class.

Scan and list limits:

- Any user can attach to a host tun device that has no owner or group and a free queue (a
  persistent device nobody holds, or a multiqueue device: `ip tuntap` or a networkd `.netdev`
  without `User=`/`Group=` or with `MultiQueue=`) and is then a carrier for their own process.
- The check of a tun holder holds a second reference to its device for four system calls. A
  holder re-creating a single-queue device of the same name in that moment (OpenVPN restarting
  with `dev tun0`) can get `EBUSY` (read from the kernel source, not tested).
- A scan stops at 2 s, 65536 entries of `/proc`, 4096 descriptors in a process or 64 checks of
  a tun holder, and any user can make it stop early; carriers beyond the cut are missing, the
  status says `partial`, and they show as ordinary.
- A carrier is known only after a scan: about one scan period (10 s) late, later while a scan
  runs long; a new tunnel interface makes flows inner after the next interface read.
- A listed program whose executable was replaced on disk ("(deleted)") is not listed until it
  restarts; tun holders are recognised all the same.
- A mount root made without `nosuid` is trusted as it shows; a path entry trusts its path, so
  whoever can write the directory decides what it names; any user who runs a listed program is a
  carrier by that program's identity.
- Without a route watcher (its socket could not be opened; a problem says so) every inner answer
  costs a route lookup within the budget.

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
`tunnels:`, `identity:` when there is a [program identity](#program-identity) warning,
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
