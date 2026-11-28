# Research & Design Decisions: desktop-split

## Summary
- **Feature**: `desktop-split`
- **Discovery Scope**: Complex integration (packaging, kernel event, daemon API, three clients, new TUI views)
- **Key Findings**:
  - The kernel already puts the executable's inode and device on every event; the `unknown`
    rows come from two other places: the wire name `"unknown"` for programs outside the rules
    file, and bytes on socket cookies no hook ever bound (sockets older than the daemon, and
    accepted inbound sockets sending their replies).
  - Debian forky ships Hyprland 0.57 (Lua configuration only), Ubuntu 26.04 ships 0.53
    (`.conf` only): the Hyprland package needs both snippet formats.
  - Kernel WireGuard's outer transport never passes `socket_connect` / `socket_sendmsg`, so it
    is neither double-counted nor visible; only userspace tunnel daemons double-count.
  - The API serves no received bytes and no time series; the per-entry minute and hour
    buckets exist only inside the daemon.
  - The rules decoder rejects unknown keys, so a temporary rule cannot be a new key in the
    overlay file.

## Research Log

### Where `unknown` comes from
- **Sources**: `bpf/snitch.bpf.c:286-357`, `cmd/snitchd/events.go:98-112`, `apievent.go:26-47`,
  `internal/api/bytes.go:155,237-246`, `internal/table/tree.go:191-199,254-256`.
- **Findings**: `exe_ino`/`exe_dev` are on every event; the path is written for programs with
  id 0. `toEvent` names every such program `"unknown"`. Separately, bytes on a cookie without
  an event are parked and after two sweeps booked to `Key{Program:"unknown"}`.
- **Implications**: no kernel change is needed for identity on events. The bucket needs a
  socket-to-owner resolution that does not depend on a connect event.

### Process ancestry in a BPF LSM program (Linux >= 6.12)
- **Sources**: kernel v6.12 `kernel/bpf/verifier.c` (BTF_TYPE_SAFE_RCU: `real_parent`),
  `fs/bpf_fs_kfuncs.c`, `kernel/bpf/helpers.c`, docs.kernel.org/bpf/kfuncs.html.
- **Findings**: `real_parent` is walkable under RCU (implicit in non-sleepable LSM programs).
  `bpf_get_task_exe_file` needs a trusted task, i.e. `bpf_task_acquire` per ancestor plus a
  file get/put and `task_lock`. `BPF_CORE_READ(parent, mm, exe_file, f_inode, i_ino)` takes no
  lock and no reference; it is racy but fault-safe.
- **Implications**: the trace informs only (6.5), so the lock-free CO-RE walk is chosen; depth
  8, constant-bound loop. Not run on a kernel yet: the verifier is the first gate.

### Tunnel transport
- **Sources**: kernel v6.12 `drivers/net/wireguard/socket.c`; tailscale.com/kb/1015;
  OpenSnitch FAQ; `bpf/snitch.bpf.c:205-219`; `.kiro/steering/roadmap.md`.
- **Findings**: kernel WireGuard transmits through `udp_tunnel_xmit_skb`, outside the hooks
  (inferred from source, not tested). Userspace daemons (tailscaled, wireguard-go, OpenVPN)
  hold a `/dev/net/tun` descriptor whose `fdinfo` names the interface. 100.64.0.0/10 is not in
  the local list; Tailscale's IPv6 range is inside fc00::/7 and therefore local.
- **Implications**: a carrier is "a program holding a tun descriptor" plus an operator list.
  No other tool documents a solution; this is original design and needs the host check.

### GeoIP data and reader
- **Sources**: db-ip.com/db/download (country, ASN, city lite), maxmind.com/en/geolite2/eula,
  ipinfo.io/developers/ipinfo-lite-database, packages.debian.org geoip-database,
  github.com/oschwald/maxminddb-golang.
- **Findings**: DB-IP Country Lite + ASN Lite: CC BY 4.0, no account, MMDB, monthly, about
  17 MB together; attribution "IP Geolocation by DB-IP" with a link. GeoLite2 needs an account
  and restricts redistribution. No distro package ships an MMDB. `maxminddb-golang/v2` is ISC,
  pure Go, `Lookup(netip.Addr)`, depends on `x/sys` only.
- **Implications**: operator-installed DB-IP files; coordinates from an embedded
  country-centroid table (Natural Earth, public domain), so no city database is needed.

### Terminal charts and map
- **Sources**: github.com/NimbleMarkets/ntcharts, naturalearthdata.com/about/terms-of-use,
  `cmd/snitch/imports_test.go:19-29`.
- **Findings**: ntcharts supports Bubble Tea v2 but is on the project's forbidden-import list
  and has no map. A 360x180 one-bit land mask is 8.1 KB. Braille gives 2x4 dots per cell.
- **Implications**: build a small pure braille canvas; no new client dependency.

### Packaging several debs and Hyprland integration
- **Sources**: lintian tag pages, systemd.preset(5), wiki.hypr.land 0.53 and 0.57,
  hypr.land/news/update57, qa.debian.org madison, `.dagger/deb.go`, `.dagger/smoke.go`.
- **Findings**: package names `snitch`, `snitch-kde`, `snitch-hyprland` are free in Debian and
  Ubuntu. `dpkg-deb` expands no substvars: the version is written literally. Plain Hyprland
  runs neither XDG autostart nor user units reliably; its own start hook is the robust
  mechanism. Window-rule syntax differs between 0.53 and 0.57 and the composed rules are not
  verified on either.
- **Implications**: front-end packages are `Architecture: all`, files only, no maintainer
  scripts; the Hyprland snippets are tested on both distributions in the host check.

## Architecture Pattern Evaluation

| Option | Description | Strengths | Risks / Limitations | Notes |
|--------|-------------|-----------|---------------------|-------|
| One binary, three packages | All verbs stay in `/usr/bin/snitch`; front-end packages ship session files only | No second build, no version skew, front ends are `all` | The headless binary links the D-Bus client (pure Go, no runtime dependency) | Selected |
| One binary per front end | `snitch-tray`, `snitch-watch` binaries in their packages | Smallest headless binary | Three build proofs, shared-code skew, larger release | Rejected |
| Pending questions held by the watcher | `snitch ask` talks to the watcher | Exact queue | Needs a second IPC channel (fifo and runtime-dir use are banned by the pins) | Rejected |
| Pending questions derived from the daemon | `snitch ask` reads a snapshot and applies the question policy | Stateless, one source of truth, any front end can do it | Snooze is per front end | Selected |

## Design Decisions

### Decision: Socket owner resolution instead of a new hook
- **Context**: bytes on sockets without a connect event land in `unknown` (5.1, 5.4).
- **Alternatives Considered**:
  1. An observing hook on `accept` — touches fail-safe 1 ("nothing decides on accept").
  2. A read-only BPF iterator over tasks' files, run by the daemon when parked cookies exist.
- **Selected Approach**: 2. The iterator emits `{cookie, pid, exe_ino, exe_dev}` for socket
  files; the daemon binds parked cookies to their owner and marks them `inbound` or `earlier`.
- **Rationale**: no hook on the decision or accept path; an iterator cannot return a verdict.
- **Trade-offs**: a socket closed before the next resolution stays `unidentified` (5.3).
- **Follow-up**: measure the iteration cost on a host with many descriptors; rate-limit.

### Decision: Lock-free ancestor walk, names resolved in the daemon
- **Context**: 6.1–6.6 within the ring-buffer budget.
- **Selected Approach**: eight `{pid, exe_dev, exe_ino}` slots filled by CO-RE reads; the
  daemon names them from the `programs` snapshot and a path cache keyed by inode and device.
- **Rationale**: no locks or references on the decision path; a failed read ends the walk.
- **Trade-offs**: an ancestor that exec'd after the fork shows its current executable.

### Decision: Temporary rules as a daemon-side layer with a deadline
- **Context**: 4.4; the overlay format rejects unknown keys.
- **Selected Approach**: `rule.add` gains an optional `ttl`; such rules live in
  `/var/lib/snitch/temporary.json` with an absolute deadline and are merged after the overlay.
- **Rationale**: no change to the rules file format; expiry survives a restart.
- **Trade-offs**: a third rule source (`temporary`) in `rules` replies and the TUI.

### Decision: The allow keys follow a daemon fact
- **Context**: 4.13: no allow from the popup before `write-gate`.
- **Selected Approach**: the popup offers `o`/`O` only when the status carries
  `writeGate: true`; this spec never sets it. `write-gate` will.
- **Rationale**: no build variants, no client release when `write-gate` lands.

### Decision: Received bytes need an observing ingress counter
- **Context**: 10.1 asks for sent and received; only egress bytes are counted.
- **Alternatives Considered**: drop "received" from 10.1; count at `cgroup_skb/ingress`.
- **Selected Approach**: an ingress counter that only adds to the per-cookie map and returns
  "pass" on every path. **Needs the operator's explicit go** because it is the first program on
  the inbound path; without it 10.1 is amended to sent bytes only.
- **Trade-offs**: one more program whose verifier failure must leave the daemon attached and
  counting egress.

### Decision: Build the canvas, adopt the MMDB reader
- **Selected Approach**: `internal/chart` (pure braille/ASCII canvas, line plot, land mask);
  `github.com/oschwald/maxminddb-golang/v2` in the daemon only.
- **Rationale**: ntcharts is forbidden by `imports_test.go`; the reader is small, ISC, and a
  hand-written MMDB parser would be an untrusted-input decoder to fuzz for no gain.

### Decision: One spec, six shippable increments
- **Context**: the review gate asks to split independent seams; the operator asked for one
  overarching spec.
- **Selected Approach**: one spec whose tasks are grouped into increments that each release
  on their own (packaging first), so a later increment never blocks an earlier one.

## Risks & Mitigations
- Verifier rejects the ancestor walk or the iterator on 7.x kernels — both are optional
  programs: failure to load is logged and counted, the daemon runs without them.
- Event grows from 336 to 472 bytes — the ring buffer doubles to 2 MiB; `event_lost` is
  compared before and after under `scripts/enforce-test.sh` load (5.5).
- Hyprland window rules unverified on 0.53 and 0.57 — the host check covers both; a wrong rule
  costs placement only, never the question.
- Tunnel heuristic mislabels a carrier's control plane — only non-DNS UDP of a carrier is
  transport; the operator list can add or exclude; the label never affects a verdict.
- DB-IP files change their type strings — only `DecodePath` on documented fields is used; an
  unreadable file means "location unavailable", never an error path for decisions.

## References
- Kernel v6.12: `fs/bpf_fs_kfuncs.c`, `kernel/bpf/helpers.c`, `kernel/bpf/verifier.c`, `drivers/net/wireguard/socket.c`
- https://db-ip.com/db/download/ip-to-country-lite , https://db-ip.com/db/download/ip-to-asn-lite
- https://github.com/oschwald/maxminddb-golang
- https://www.naturalearthdata.com/about/terms-of-use/
- https://wiki.hypr.land/0.57.0/configuring/core/ , https://wiki.hypr.land/0.53.0/Configuring/Keywords/
- https://lintian.debian.org/tags/maintainer-script-calls-systemctl.html
