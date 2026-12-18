# Design Document: desktop-split

## Overview

**Purpose**: snitch becomes a headless backend with a terminal client, plus optional desktop
front ends, and its picture of the host becomes complete: every connection names its program
and its process trace, tunnel transport is counted apart, destinations carry country and
network, and the terminal UI gains a world map, a bandwidth chart and a protocol chart.

**Users**: the operator on a server without a desktop, on KDE Plasma, on Hyprland without
KDE, and authors of front ends for other desktops.

**Impact**: the single deb of v1.2.0 becomes three; the kernel event grows by a trace; the API
gains optional facts and three requests; the `snitch` binary gains the verbs `watch`, `ask`
and `api`, and three views.

### Goals
- `apt install ./snitch_*.deb` on a headless host pulls nothing of a desktop (1.1–1.6).
- A question can be answered in a terminal on any desktop, with one key (4.1–4.13).
- No `unknown` row; a trace on every question (5, 6).
- Totals and charts count tunnelled traffic once (7).
- Location and three views from local data only (8, 9, 10).
- Everything a shipped front end does is documented for third parties (12).

### Non-Goals
- `write-gate` (the popup's allow keys stay off until that spec sets its status fact).
- Verdicts by location, trace or tunnel class.
- Editing a user's compositor or bar configuration; packages for other desktops.
- Shipping or downloading a GeoIP database.
- Seeing or blocking kernel WireGuard's outer transport (it bypasses the hooks; documented).

## Boundary Commitments

### This Spec Owns
- The package set `snitch`, `snitch-kde`, `snitch-hyprland`: contents, relations, build,
  smoke, lintian, release assets.
- The verbs `snitch watch`, `snitch ask`, `snitch api`, and the views map, bandwidth,
  protocols with a help overlay.
- The optional wire facts `trace`, `tunnel`, `country`/`asn`/`asOrg`, `origin`, `bytesRecv`,
  `Status.Geo`, `Status.Tunnels`, and the requests `series`, the `ttl` of `rule.add`.
- The kernel additions: the trace in `struct event`, the socket-owner iterator, the ingress
  byte counter (the last only with the operator's go, see Security Considerations).
- Temporary rules as a third rule source with a deadline.
- `docs/frontends.md`, `docs/hyprland.md`, the README's install section.

### Out of Boundary
- Who may write (`internal/api/auth.go`, the operator file): unchanged; `write-gate` owns it.
- The verdict path of `bpf/snitch.bpf.c` (`decide`, the rules trie, local-net lists, heartbeat,
  kill): no new branch that returns deny; the local lists stay as they are.
- The rules file and overlay format (`internal/rules/decode.go`): no new key.
- The base package's maintainer scripts and boot setting (`lsm-activation` 7).
- The tray's model and D-Bus code beyond showing the trace and closing covered questions.

### Allowed Dependencies
- `snitch` binary: the packages pinned in `cmd/snitch/pins_test.go` plus `internal/popup`,
  `internal/spawn`, `internal/chart`, `internal/geomap`; `os/exec` only in `internal/spawn`.
- Daemon: plus `github.com/oschwald/maxminddb-golang/v2` (only in `internal/geo`), `x/sys`
  netlink for route lookups (only in `internal/tunnel`) and, since task 2.3 (2026-11-29), for
  the read-only socket-diagnostics request of the owner lookup (only in `cmd/snitchd`: a
  socket's cookie is not its inode, so the inbound-versus-earlier join is exact only through
  `inet_diag_msg.idiag_cookie`; no destroy, no create).
- `internal/tui`, `internal/chart`, `internal/geomap`, `internal/popup`, `internal/table`
  stay pure: no sockets, no `os`, no charm.land imports (only `internal/term` has those).
- Front-end packages depend on `snitch (= version)` and nothing else hard.

### Revalidation Triggers
- A change to `struct event` (size 472, offsets), the ring-buffer size or `SS_MAX`.
- A change to `api.Event`, `api.Entry`, `api.Status` or the `series` reply.
- A change to the question policy (`ask.From`, `ask.RuleFor`) — tray, popup and
  `docs/frontends.md` follow.
- A file moving between packages (needs `Breaks`/`Replaces`).
- `write-gate` landing: it sets `Status.WriteGate` and thereby turns the allow keys on.
- A new Hyprland configuration syntax: `packaging/hyprland/*` and `docs/hyprland.md`.

## Architecture

### Existing Architecture Analysis
- The daemon pump (`cmd/snitchd/events.go`) decodes fixed-size records, annotates once per
  event (DNS name), feeds `api.Table` and fans out fresh events; the DNS name is the pattern
  every new annotation follows (lookup in `onRecord`, field on `Event`, copied to `Entry`,
  fact in `Status`).
- Clients are pure models over `internal/client` messages; I/O sits in one adapter each
  (`internal/term`, `internal/sni`). `cmd/snitch/pins_test.go` and `imports_test.go` enforce
  the layers and the request literals per package.
- `internal/tui` has one boolean for its two views and a full 78-column key line.
- `.dagger/deb.go` builds one tree; `smoke.go` runs ten groups against one deb.

### Architecture Pattern & Boundary Map

```mermaid
graph TB
  subgraph Kernel
    H[LSM hooks: event + trace]
    I[socket-owner iterator]
    C[cgroup byte counters egress, ingress]
  end
  subgraph snitchd
    P[event pump] --> A[annotators: dns, geo, tunnel, trace names]
    A --> T[api.Table + series]
    O[owner resolver] --> T
    R[rules: file, overlay, temporary]
  end
  H --> P
  I --> O
  C --> T
  T --> S[API socket]
  R --> S
  subgraph "package snitch"
    S --> TUI[snitch TUI: overview, egress, map, bandwidth, protocols]
    S --> V[snitch status, default, api, ask]
  end
  subgraph "package snitch-hyprland"
    W[snippet starts snitch watch] --> V
  end
  subgraph "package snitch-kde"
    K[autostart starts snitch tray] --> S
  end
  X[third-party front end] --> S
```

- **Selected pattern**: the existing one — annotate in the daemon, serve optional facts,
  render in pure client models. Front-end packages are files that start verbs of the one
  binary.
- **New components**: `internal/geo`, `internal/tunnel` (daemon annotators),
  `internal/popup` (question model), `internal/spawn` (terminal launcher), `internal/chart`
  (canvas), `internal/geomap` (centroids, land mask).
- **Steering compliance**: fail-safes unchanged; delegates not interfaces; every loop a
  `jobs.Job`; caps of 300 lines per file and 40 per function drive the file split below.

### Technology Stack

| Layer | Choice / Version | Role in Feature | Notes |
|-------|------------------|-----------------|-------|
| Kernel | BPF C, CO-RE, clang 21.1.8 (pinned image) | trace walk, task-file iterator, ingress counter | bindings regenerated and committed |
| Daemon | Go 1.26, cilium/ebpf v0.22 | annotators, series, temporary rules | |
| Daemon library | `github.com/oschwald/maxminddb-golang/v2` (ISC) | MMDB lookups | new; daemon only; added to the snitch binary's forbidden imports |
| Client | Bubble Tea v2, Lip Gloss v2 via `internal/term` | popup and three views | no new client dependency |
| Data | DB-IP Country Lite + ASN Lite (CC BY 4.0), operator-installed | country, network | `/var/lib/snitch/geo/` |
| Data | Natural Earth 1:110m land (public domain) | embedded 360x180 land mask, country centroids | generated once by `tools/landmask`, bytes committed |
| Packaging | `dpkg-deb`, dagger | three debs | front ends `Architecture: all` |

## File Structure Plan

### Directory Structure
```
bpf/
├── snitch.bpf.c            # + trace slots in struct event, bounded ancestor walk
├── owners.bpf.c            # NEW iter/task_file: {cookie, pid, exe_ino, exe_dev} (own object "Owners")
└── counters.bpf.c          # NEW cgroup_skb/ingress byte counter (own object "Ingress", optional)
internal/
├── geo/                    # NEW daemon: MMDB reader, reload on stamp, Lookup(addr) -> Place
│   ├── geo.go              #   Reader, Open, Lookup, Facts
│   └── reload.go           #   stamp poll job, atomic swap
├── tunnel/                 # NEW daemon: carriers and routes
│   ├── carriers.go         #   tun-fd scan of /proc, operator list, Class(event) -> "", transport
│   └── routes.go           #   netlink route lookup: is addr via a tunnel interface
├── popup/                  # NEW pure: question screen model, keys, 0.6 s gate
│   ├── model.go            #   Model, Update, Render -> tui.Screen-compatible lines
│   └── pending.go          #   Oldest(entries, rules, snoozed) -> ask.Question
├── spawn/                  # NEW the only os/exec user: terminal command from config
├── chart/                  # NEW pure: braille/ASCII canvas, line plot, marks
│   ├── canvas.go
│   └── line.go
├── geomap/                 # NEW pure: centroids, embedded land mask, projection
│   ├── mask.go             #   //go:embed land.bin
│   └── centroid.go
├── api/                    # + trace, tunnel, place, origin fields; series.go NEW; ttl in Request
├── ask/                    # + Temporary in RuleFor, transport skip in From
├── tui/                    # view enum; viewmap.go, viewband.go, viewproto.go, help.go NEW
├── table/                  # + protocols.go (by proto/port), places.go (by country) NEW
└── conf/                   # + terminal, temporary, snooze, charset keys (no longer ignored)
cmd/snitchd/
├── trace.go                # NEW decode trace slots, name ancestors (path cache by ino+dev)
├── owners.go               # NEW run the iterator when cookies are parked; bind owners
├── geofacts.go             # NEW geo annotator + Status.Geo
├── tunnelfacts.go          # NEW tunnel annotator + Status.Tunnels
├── temporary.go            # NEW temporary rule store, expiry job, state file
└── apiseries.go            # NEW the series request
cmd/snitch/
├── watch.go                # NEW verb: client job + ask.Queue + spawn
├── ask.go                  # NEW verb: popup program in the current terminal
└── apiverb.go              # NEW verb: pass request lines, print reply lines
packaging/
├── control                 # base: Recommends bpftool only
├── kde/control                            # NEW
├── hyprland/control                       # NEW
├── hyprland/snitch.conf, snitch.lua       # NEW compositor snippets (0.53 / 0.57)
└── hyprland/waybar-snitch.jsonc           # NEW bar example
tools/landmask/             # NEW generator for internal/geomap/land.bin and centroids
docs/
├── frontends.md            # NEW the front-end guide (12)
└── hyprland.md             # NEW watcher, keys, bindings, bar
scripts/
├── split-check.sh          # NEW host check: packages, watcher, ask (operator)
└── frontend-example.sh     # NEW the guide's minimal front end, run by the smoke
```

### Modified Files
- `bpf/contract.h`, `bpf/snitch.bpf.c` — event size 472, trace offsets, ring 2 MiB, `SS_MAX` 9
  (`trace_cut` is not a counter; the new one is `owner_miss`).
- `internal/bpf/gen.go` and bindings — two more bpf2go objects (`Owners`, `Ingress`).
- `cmd/snitchd/decode.go`, `fuzz_test.go`, `events.go`, `apievent.go`, `counting.go`,
  `apiwrite_rules.go`, `api.go` — new record size, annotators, received bytes, `ttl`, facts.
- `internal/api/types.go`, `table.go`, `bytes.go`, `window.go`, `dispatch.go` — fields,
  `origin`, received bytes in buckets, `series`.
- `internal/tray/questions.go`, `internal/sni/notify.go` — trace in the note body; close a
  note whose key became covered.
- `internal/tui/model.go`, `screen.go`, `keys.go`, `overview.go`, `nav.go` — view enum, keys
  `m` `b` `p` `?`, country/network column, `unidentified` and tunnel marks.
- `cmd/snitch/main.go`, `pins_test.go`, `imports_test.go` — verbs; pinned packages; the
  MMDB module forbidden in the client.
- `.dagger/deb.go`, `.dagger/smoke.go`, `.github/workflows/release.yml` — three debs.
- `desktop/snitch-tray.desktop`, `packaging/conffiles`, `internal/lsm/scripts_test.go` — the
  autostart entry leaves the base package (reverting that part of `ff492b0`).
- `README.md`, `docs/tray.md`, `docs/tui.md`, `docs/daemon.md`, `docs/ci-debs.md`,
  `examples/api.md`, `.kiro/steering/*`, `CLAUDE.md`.

## System Flows

### A question on Hyprland
```mermaid
sequenceDiagram
  participant D as snitchd
  participant W as snitch watch
  participant T as terminal
  participant Q as snitch ask -key K
  D->>W: event (fresh, with trace)
  W->>W: ask.From, Queue.Offer, Next
  W->>T: spawn configured terminal
  T->>Q: start
  Q->>D: status, rules, snapshot 15m
  Q->>Q: find K, render, gate 0.6 s
  Q->>D: rule.add (x, or X with ttl)
  D-->>Q: reply or refusal
  D->>W: state line (rules changed)
  W->>W: K covered, Settle, Next
```
`snitch ask` without `-key` takes the oldest uncovered question from the same snapshot, so a
compositor binding works without the watcher's state. A failed spawn leaves the question
queued and logs once (4.10).

### Naming a socket nobody saw connect
```mermaid
graph LR
  B[bytes on unbound cookie] --> P[parked]
  P -->|next sweep, at most every 10 s| I[run owner iterator]
  I -->|cookie found| N[bind: program by exe, origin inbound or earlier]
  I -->|not found twice| U[row unidentified, counter owner_miss]
```

## Requirements Traceability

| Requirement | Summary | Components | Interfaces | Flows |
|-------------|---------|------------|------------|-------|
| 1.1, 1.2, 1.3 | base contents, no deps, no desktop pull | packaging/control, deb.go | — | smoke group 11 |
| 1.4 | terminal client complete alone | cmd/snitch | existing verbs | smoke group 7 |
| 1.5 | maintainer behaviour kept | packaging/postinst, prerm, postrm | — | smoke group 9 |
| 1.6 | upgrade from 1.2.0 | kde control `Breaks`/`Replaces` | — | smoke group 12 |
| 2.1–2.6 | KDE package | packaging/kde, desktop entry | — | smoke group 13 |
| 3.1–3.3, 3.5 | Hyprland package, snippets | packaging/hyprland, docs/hyprland.md | — | smoke group 14, split-check |
| 3.4 | tray in a bar's tray host | internal/sni (unchanged) | SNI | split-check |
| 3.6 | both installed, answers close | popup, tray | state line, table.Cover | question flow |
| 4.1, 4.2 | one question, queue | cmd/snitch/watch.go, ask.Queue, spawn | — | question flow |
| 4.3, 4.9, 4.12 | answers as overlay rules, refusal shown, no mode change | popup, ask.RuleFor | `rule.add` | question flow |
| 4.4 | temporary answers | temporary.go, api.Request.TTL | `rule.add` ttl | — |
| 4.5, 4.6 | snooze, 0.6 s gate | ask.Queue (configurable snooze), popup | — | — |
| 4.7 | `snitch ask` oldest pending | popup/pending.go | status, rules, snapshot | question flow |
| 4.8 | reader sees facts only | popup, client.Role | — | — |
| 4.10, 4.11 | terminal fails, daemon down | watch.go, client backoff | — | — |
| 4.13 | allow keys wait for write-gate | popup, api.Status.WriteGate | status | — |
| 5.1, 5.2 | identity on every event, path shown | events.go, apievent.go, table, tui, tray | Event.Path | — |
| 5.3, 5.4 | unidentified, no `unknown` | owners.bpf.c, owners.go, api.Table | Entry.Origin, counter `owner_miss` | owner flow |
| 5.5 | no verdict change, no extra loss | snitch.bpf.c, ring size | counter `event_lost` | load check |
| 6.1–6.3, 6.6 | trace captured, cut marked, optional | snitch.bpf.c, trace.go | Event.Trace | — |
| 6.4 | same trace everywhere | popup, tray, tui detail, examples/api.md | Entry.Trace | — |
| 6.5 | informs only | boundary | — | — |
| 7.1, 7.3, 7.5, 7.8 | carrier transport marked | internal/tunnel, tunnelfacts.go | Entry.Tunnel, Status.Tunnels | — |
| 7.2 | excluded from totals, one key | table, tui (`v`) | — | — |
| 7.4 | inner flows marked | tunnel/routes.go | Entry.Tunnel = "inner" | — |
| 7.6 | no question on allowed transport | ask.From | — | — |
| 7.7 | no verdict change | boundary | — | — |
| 8.1, 8.4, 8.7 | country, network | internal/geo, geofacts.go, tui, popup | Entry.Country, ASN, ASOrg | — |
| 8.2 | never a network lookup | internal/geo (file only), imports test | — | — |
| 8.3, 8.5, 8.6 | absent database, reload, attribution | geo/reload.go | Status.Geo | — |
| 9.1–9.7 | world map | chart, geomap, tui/viewmap.go, table/places.go | — | — |
| 10.1–10.3, 10.7 | bandwidth chart | apiseries.go, counters.bpf.c, tui/viewband.go | `series`, summary | — |
| 10.4, 10.5 | protocol chart | table/protocols.go, tui/viewproto.go | snapshot | — |
| 10.6 | keys and help | tui/keys.go, help.go | — | — |
| 11.1–11.4 | release, smoke, lintian, reproducible | deb.go, smoke.go, release.yml | — | — |
| 11.5, 11.8 | README, API document | docs | — | — |
| 11.6, 11.7 | tests, host checks | tests below, split-check.sh | — | — |
| 12.1–12.3, 12.6 | front-end guide, example, rules of conduct | docs/frontends.md, frontend-example.sh, apiverb.go | `snitch api` | — |
| 12.4 | shipped front ends use documented facts only | pins_test (request allowlist) | — | — |
| 12.5 | stability statement | docs/frontends.md, release notes | — | — |

## Components and Interfaces

| Component | Layer | Intent | Req | Key Dependencies | Contracts |
|-----------|-------|--------|-----|------------------|-----------|
| struct event + walk | kernel | trace on every event | 5.5, 6.1–6.3, 6.6 | CO-RE | Event |
| owners iterator | kernel | socket to owner | 5.3, 5.4 | iter/task_file | Batch |
| ingress counter | kernel | received bytes | 10.1 | cgroup_skb | State |
| internal/geo | daemon | address to place | 8 | maxminddb (P0) | Service |
| internal/tunnel | daemon | carrier and inner class | 7 | /proc, netlink (P1) | Service |
| temporary store | daemon | rules with a deadline | 4.4 | rules.Merge (P0) | State |
| series | daemon API | time series per program | 10.1–10.3, 10.7 | api.Table buckets (P0) | API |
| internal/popup | client, pure | the question | 4, 6.4, 8.7 | ask, table.Cover (P0) | State |
| cmd/snitch watch | client | queue and terminal | 4.1, 4.2, 4.10, 4.11 | client, spawn (P0) | Service |
| internal/chart, geomap | client, pure | drawing | 9, 10 | — | Service |
| tui views | client, pure | map, bandwidth, protocols, help | 9, 10 | table, chart | State |
| packages | packaging | three debs | 1, 2, 3, 11 | dagger | Batch |

### Kernel

#### struct event (bpf/snitch.bpf.c)
```c
struct trace_slot { __u32 pid; __u32 exe_dev; __u64 exe_ino; };   /* 16 bytes */
#define TRACE_DEPTH 8
/* appended after path[256] at offset 336 */
struct trace_slot trace[TRACE_DEPTH];   /* @336, 128 bytes */
__u8  trace_len;                        /* @464: slots filled, 0..8 */
__u8  trace_cut;                        /* @465: 1 if an ancestor above the last slot exists */
__u8  pad[6];                           /* @466 */
/* CONTRACT_SIZE(struct event, 472) */
```
- Walk: from `group_leader`, up `real_parent`, at most 8 steps, stop at pid 0 or 1 or when
  parent equals self; each read is `BPF_CORE_READ`, a failed read ends the walk with the slots
  so far. The walk runs after the verdict is computed and only when the event record was
  reserved; it has no return value the verdict path reads.
- Ring buffer `1 << 21`. `FLAG_WANT_PATH` semantics unchanged.
- **Invariant**: no statement added to `decide()` or before the verdict is fixed.

#### owners iterator (bpf/owners.bpf.c, object `Owners`)
- `iter/task_file`: for each file that is a socket, emits
  `struct owner { __u64 cookie; __u64 exe_ino; __u32 exe_dev; __u32 pid; }` (24 bytes,
  contract-pinned) through the iterator's seq file. Read-only; loaded and attached
  separately; load failure is logged, `Status.Counters` shows it unavailable, and parked
  bytes then become `unidentified` after two sweeps as they become `unknown` today.

#### ingress counter (bpf/counters.bpf.c, object `Ingress`)
- `cgroup_skb/ingress`: adds `skb->len` to a per-cookie LRU map `bytes_in` (same shape as
  `bytes`), then `return 1`. The program has exactly one return statement and no branch that
  reads a rule, the mode or the kill switch. Attached only when the daemon runs with
  `-count-in` (default on after the operator's go; the flag is the off switch).

### Daemon

#### internal/geo
```go
type Place struct {
    Country string // ISO 3166-1 alpha-2, "" if unknown
    ASN     uint32
    ASOrg   string
}
type Facts struct { // -> api.GeoStatus
    Available   bool
    Reason      string    // why not, in one sentence
    Built       time.Time // database build time
    Attribution string
}
func Open(dir string) (*Reader, Facts)            // never returns an error path that stops the daemon
func (r *Reader) Lookup(a netip.Addr) (Place, bool) // false for local, tunnel-inner, or no data
```
- Files: `/var/lib/snitch/geo/country.mmdb`, `asn.mmdb` (`-geo DIR`). Root-owned, not
  group/other writable, else ignored with a reason (the operator-file rule).
- `reload.go`: a job stats both files every 2 s and swaps the reader through
  `atomic.Pointer` when a stamp changes (8.5).
- **Postcondition**: no network I/O; only `os.Open`/mmap of the two paths (8.2).

#### internal/tunnel
```go
type Class string // "", "transport", "inner"
func (s *State) Carrier(exe ExeKey) bool                         // tun-fd holder or listed
func (s *State) Classify(exe ExeKey, a netip.Addr, proto uint8, port uint16) Class
type Facts struct { Carriers []string; Interfaces []string; Note string }
```
- Carriers: every 10 s scan `/proc/*/fdinfo/*` for `iff:` lines (a held `/dev/net/tun`), plus
  the programs named in `/etc/snitch/tunnels` (one name or absolute path per line; same
  ownership rule as the operator file). `transport` = a carrier's UDP flow to a non-local
  address on a port other than 53; a line `name tcp` in the list extends it to TCP (OpenVPN
  over TCP). Everything else a carrier sends is an ordinary connection (7.8).
- `inner` = any program's flow whose route (netlink `RTM_GETROUTE`, cached per destination
  address for 30 s and emptied on any route, rule or link change; amended 2026-12-05, task
  5.2: a matched prefix can contain throw or more specific routes) leaves through an interface of kind `tun` or `wireguard`.
- `Facts.Note` states when a kernel WireGuard interface exists: its outer transport is not
  visible to snitch.

#### temporary store (cmd/snitchd/temporary.go)
```go
type TempRule struct { Rule rules.Rule; Until time.Time }
```
- `rule.add` with `ttl` (1m..24h) appends here instead of the overlay; persisted to
  `/var/lib/snitch/temporary.json` (0600, temp file + rename); merged after the overlay with
  `Source = "temporary"`; a job drops rules past `Until` and reloads. On start, rules past
  `Until` are dropped before the first load (4.4). A corrupt file is renamed aside and
  ignored: fewer rules, never a stuck daemon.

#### API additions (internal/api)
```go
type TraceStep struct {
    Pid     int    `json:"pid"`
    Program string `json:"program,omitempty"` // configured name
    Path    string `json:"path,omitempty"`
}
// Event and Entry gain, all omitempty:
//   Trace []TraceStep; TraceCut bool
//   Tunnel string            // "transport" | "inner"
//   Country string; ASN uint32; ASOrg string
// Entry gains: Origin string ("inbound" | "earlier" | "unresolved"), BytesRecv uint64, RateRecv uint64
// Status gains: Geo *GeoStatus; Tunnels *TunnelStatus; WriteGate bool (never set here)
// Request gains: TTL string (rule.add); Program string, Path string (series)
type SeriesPoint struct {
    T    time.Time `json:"t"`
    Sent uint64    `json:"sent"`
    Recv uint64    `json:"recv"`
}
// Reply gains: Series []SeriesPoint; Step string ("1m" | "1h"); From time.Time; RecvCounted bool
```
- `series` (reader): `window` as for `snapshot`; without `program`/`path` the sum over all
  entries excluding `tunnel == "transport"` unless `transport: true`. 15m..1h use the minute
  ring, 24h and 7d the hour ring; `From` is the daemon's start when later than the window's
  start (10.7). The client extends the series live from summaries.
- A program with id 0 keeps `program: "unknown"` on the wire for old clients and always
  carries `path`; `unidentified` is the clients' label for `path == ""` (an event with only
  `comm`, or the entry of never-bound bytes, marked `origin: "unresolved"`) (5.2, 5.3).
- A v1.3.0 daemon ignores unknown fields and would make a temporary answer
  permanent. Offer temporary keys only after a status version of at least
  v1.4.0 on the same connection. Closing that connection ends the question.
  Allow keys additionally require the write gate.

### Clients

#### internal/popup (pure)
```go
type Model struct { /* question, role, gate deadline, notice, writeGate, sizes */ }
func New(q ask.Question, e api.Entry, role api.Role, st api.Status, now time.Time, temporary time.Duration) Model
func (m *Model) Key(key string, now time.Time) (api.Request, bool)
func (m Model) Done() (int, bool)
func (m Model) Render() string
func Oldest(entries []api.Entry, r table.Rules, scope ask.Scope) (ask.Question, api.Entry, bool)
```
- Keys: `x` block, `X` block temporarily, `esc` later; `o`, `O` only when
  `st.WriteGate` (4.13). Keys before `now + 600 ms` are dropped (4.6). A reader gets no answer
  keys and the line "only <operator> can answer" (4.8). A refusal shows the daemon's text and
  stays open (4.9). Exit codes: 0 answered or nothing pending, 3 later, 1 daemon down.
- The screen shows program (name or path), destination with name, country and network,
  protocol/port, verdict, and the trace, innermost first, with "… cut" when `TraceCut`.

#### cmd/snitch watch
- A `jobs.Run` of the client job and the loop: `ask.From` → `Queue.Offer`; `Next` →
  `spawn.Terminal(ctx, conf.Terminal, "snitch", "ask", "-key", key)`; on child exit `Settle`
  (0 answered, 3 unanswered with `conf.Snooze`, other exits retain the open question for delayed retry). On a state line, questions
  whose key `table.Cover` now finds are settled as answered (3.6). One instance per user
  (advisory lock under the user's config directory); a second start exits 1.
- `internal/spawn`: `Terminal(ctx context.Context, cmdline []string, argv ...string) (<-chan int, error)`; the
  configured `terminal = ["foot", "--app-id=snitch-ask", "-e"]` is an argument vector, never
  a shell string. `snitch watch -terminal ARGS...` overrides the configuration; the
  Hyprland snippets start the watcher that way, so a fresh install needs no configuration file.

#### tui views
- `view` becomes an enum: overview, egress, places, bandwidth, protocols; `help` is an
  overlay. Keys: `e` (existing), `m` map, `b` bandwidth, `p` protocols, `?` help, `v`
  include tunnel transport (`T` is the trial key and stays); in a chart `[` `]` step to the previous/next program (10.2). The
  overview key line gives up its least-used hint for `? help`; all keys are in the overlay.
- `viewmap.go`: `geomap.Project(lat, lon, w, h)`; land from the mask at braille resolution,
  marks sized in three steps by log of the measure, allowed and denied by glyph and style
  (`●`/`×`, so colour is not needed, 9.7); below 24 rows, or with `charset = "ascii"`, the
  per-country table from `table.Places` (9.6). Unlocated destinations are a count line (9.5).
  The DB-IP attribution is the view's last line.
- `viewband.go`: `chart.Line` of sent and received per second; data from `series` plus
  summaries; a note "since HH:MM" when `From` is inside the window.
- `viewproto.go`: `table.Protocols(store, who)` → rows proto/port with a name table for
  well-known ports, bars by `table.Scale`; the rest as `other`.

### Packaging

#### Batch / Job Contract
- **Trigger**: `dagger call deb` / `deb-release`; **Output**: three files and sidecars.

| Package | Arch | Contents | Relations | Maintainer scripts |
|---------|------|----------|-----------|--------------------|
| `snitch` | amd64 | daemon, `snitch`, units, GRUB drop-in, helper, sample rules, docs | Recommends `bpftool` | postinst, prerm, postrm (unchanged) |
| `snitch-kde` | all | `/etc/xdg/autostart/snitch-tray.desktop` (regular file; see the note below), `/usr/share/applications/snitch-tray.desktop` | Depends `snitch (= V)`; Recommends session bus; Suggests plasma-workspace, breeze-icon-theme; Breaks+Replaces `snitch (<< 1.3.0)` | none |
| `snitch-hyprland` | all | `/usr/share/snitch/hyprland/snitch.conf`, `snitch.lua`, `waybar-snitch.jsonc` | Depends `snitch (= V)`; Suggests waybar, foot | none |

- Amendment (operator's rulings, 2026-11-28, found by the two reviews of task 1.2): the
  autostart entry is a regular file, not a conffile, and `snitch-kde` ships no maintainer
  script. dpkg keeps a conffile on remove and deletes it only on purge, so a conffile would
  leave the tray starting after `apt remove snitch-kde` (against 2.5). Deleting it from a
  `postrm` was ruled first and rejected in the second review: dpkg then treats the entry as
  deleted by the administrator, and a reinstall does not restore it (against 2.2; reproduced
  with apt in `debian:forky`). A regular file leaves with the package and returns with every
  install. A user's own disabling entry lives in their home directory and is never touched
  (2.4); an administrator's edit of the system entry is replaced on upgrade, so a system-wide
  change belongs in a site or user autostart directory that overrides it. If lintian reports
  `file-in-etc-not-marked-as-conffile` for the entry, the package carries an override with
  this justification (11.3, task 1.4).
- `deb.go`: one `debTree(name)` per package with its own control, doc directory, changelog
  and md5sums; the version literal is substituted into `Depends`. Same epoch and compression
  flags, so each stays reproducible (11.4).
- Hyprland enablement (3.2) is one line the user adds once:
  `source = /usr/share/snitch/hyprland/snitch.conf` or
  `pcall(require, "/usr/share/snitch/hyprland/snitch")`. The snippet starts `snitch watch`,
  binds `SUPER+N` to the pending question and `SUPER+SHIFT+N` to the TUI, and floats windows
  of class `snitch-ask`.
- Smoke groups added: 11 base alone (no file under `/etc/xdg`, `/usr/share/applications`;
  `apt-get install -s` of the base, simulated against an empty package status, lists no
  `dbus`, `libx`, `libwayland`, `plasma` package; amended 2026-11-28 by the review of task
  1.3: against the sibling's own status the scan is vacuous, because its boot install already
  brings a session bus, so the group simulates a host with nothing installed and dies if
  simulating the 1.2.0 deb does not list a dbus package);
  12 upgrade from the released 1.2.0 deb (the group refuses a version not above 1.2.0, so
  it can only ever prove an upgrade); 13 KDE package (files, dependency refused at a
  different version, removal leaves base and daemon); 14 Hyprland package (files, both
  snippets parse-checked by pattern, no KDE relation); 15 `scripts/frontend-example.sh`
  against the fake daemon with only the base installed (12.2). Lintian runs per file.

## Data Models

### Data Contracts & Integration
```json
{"type":"event","program":"unknown","path":"/usr/bin/curl","pid":4121,"comm":"curl",
 "addr":"203.0.113.7","port":443,"country":"DE","asn":64500,"asOrg":"Example Net",
 "verdict":"deny-default",
 "trace":[{"pid":4100,"program":"npm","path":"/usr/bin/node"},{"pid":3990,"path":"/usr/bin/bash"}]}
{"type":"rule.add","id":7,"program":"/usr/bin/curl","to":"203.0.113.7","verdict":"deny","ttl":"15m"}
{"type":"series","id":8,"window":"1h","program":"npm"}
```
Amended 2026-11-29 (review of task 3.2): the trace lists the ANCESTORS of the connecting
process only, nearest first from its parent upward, as the walk rule above it says; this
example first showed the connecting `curl` as its first step. A step is named from the loaded
programs by the executable identity the kernel read for it, else by the path remembered for
that identity (the cache of the path task), else by `/proc` while it lives; the identity is
the key, never the pid alone.
`conf` keys now read: `terminal` (argument vector), `temporary` (default `15m`), `snooze`
(default `10m`), `charset` (`auto` | `ascii`). `/etc/snitch/tunnels`: lines `name` or
`/abs/path`, optional ` tcp`.

## Error Handling

### Error Strategy
Every new source of facts is optional: absent, unreadable or failing means the fact is
missing and a status line says why. Nothing new can make the daemon exit, deny, or change a
mode.

### Error Categories and Responses
- Optional BPF object fails to load (iterator, ingress): logged once, counted as unavailable.
- Trace read faults: walk ends, event delivered with what it has (6.6).
- GeoIP file missing, wrong owner, corrupt: `Geo.Available=false` with the reason (8.3).
- The popup hides temporary actions on older daemons and displays refusals (4.9).
- Terminal cannot start: question stays queued, one log line (4.10).
- Temporary state file corrupt: moved aside, daemon continues without those rules.

### Monitoring
`Status.Counters` gains `owner_miss`; `Status.Geo`, `Status.Tunnels`; `snitchd status` prints
a line for each.

## Testing Strategy

### Unit Tests
- `popup`: each key writes exactly the rule `ask.RuleFor` gives; `X` carries `ttl`; keys
  inside 600 ms are ignored; `o`/`O` inert without `WriteGate`; reader screen has no answer
  keys; refusal keeps the model open; `Oldest` picks by `firstSeen` and skips covered keys.
- `ask`: `From` skips transport with `allow-monitor`, still asks on `deny-default`.
- `cmd/snitchd` trace decode: 0, 3, 8 slots, cut flag, record of the wrong size rejected;
  fuzz target extended to 472 bytes.
- `temporary`: expiry at the deadline, dropped on start when past, corrupt file moved aside,
  merge order file < overlay < temporary.
- `tunnel`: fdinfo fixtures for tailscaled, openvpn, none; DNS and TCP of a carrier are not
  transport; the `tcp` list line; route cache.
- `geo`: lookup against small fixture MMDB files committed as test data; missing directory, wrong
  owner, replaced file picked up; local address gives no place.
- `api`: status and entry without the new facts are byte-identical to today's goldens;
  `series` over minute and hour rings, `From` later than the window.
- `chart`/`geomap`: projection corners, mask sampling, braille and ASCII output goldens.
- `tui`: goldens for the three views and the help overlay at 80x20 and 160x50; map falls back
  to the table below 24 rows; unidentified and tunnel marks in the overview.

### Integration Tests
- `clienttest` stand-in serves trace, place, tunnel and series; `cmd/snitch` `ask` end to end
  against it (answer, later, nothing pending, daemon down); `watch` with a stub terminal.
- `scripts/frontend-example.sh` against the stand-in.
- `owners` and trace on the dev VM: `sudo scripts/root-checks.sh` gains a step that starts a
  listener and a short-lived client loop and asserts no `unknown` row and a three-level trace
  (5.4, 6.2), and compares `event_lost` before and after (5.5). Monitor mode only.

### Package Smoke
Groups 11–15 above on both distributions; groups 2 and 8 follow their files to the right
package.

### Host Check (operator)
`scripts/split-check.sh` on chandali (Plasma: tray from `snitch-kde`, `snitch ask`) and on a
Hyprland host without KDE (snippet included, `SUPER+N`, floating popup on 0.53 and 0.57, bar
module). Read-only except the answers the operator gives.

## Security Considerations
- **Fail-safe 1 and the ingress counter**: it is the first program on the inbound path. It
  counts and returns pass on its single return; it cannot read rules or mode. It still needs
  the operator's explicit go before implementation; without it 10.1 is amended to sent bytes.
- The trace, the iterator and the annotators run outside the verdict path; none can deny.
- `snitch api` forwards request lines as the calling user; the daemon authorises as today.
- The popup runs in a terminal the user configured; the watcher passes only a question key
  as an argument, never a shell string; `ask` re-reads the facts from the daemon.
- Until `write-gate`, a process of the operator's account can still call `rule.add` itself;
  this spec does not widen that: the popup adds no allow path.
- Geo and tunnel list files follow the operator-file rule (root-owned, not writable by
  others); all strings from the database pass `clean` before display.

## Performance & Scalability
- Event 472 bytes, ring 2 MiB (about 4400 events); the ancestor walk costs eight CO-RE reads
  per ancestor, 67 per event for a full eight-level trace with the cut check (counted on the
  object in task 3.1, 2026-11-29; this line first said "eight reads per event", which the
  walk's rule cannot achieve). The frame is 312 of the BPF stack's 512 bytes.
- Owner iteration at most every 10 s and only while cookies are parked.
- Two MMDB lookups per fresh event (mmap); route lookups cached 30 s per destination address.

## Migration Strategy
Six increments, each releasable alone:
1. **Packages** (1, 2, 11, 12): the base and `snitch-kde`, `snitch api`, guides. Release
   1.3.0; `snitch-kde` carries `Breaks`/`Replaces` for the moved launcher entry.
   `snitch-hyprland` is built and published from increment 4 on, because its snippets start
   `snitch watch` and `snitch ask`.
2. **Identity** (5): owners iterator, `unidentified`, paths shown.
3. **Trace** (6): event layout, bindings, decoder.
4. **Question** (3, 4): `watch`, `ask`, temporary rules, the Hyprland package; allow keys
   off until `write-gate`.
5. **Tunnels** (7).
6. **Location and charts** (8, 9, 10): geo, series, ingress counter (if approved), views.

Rollback of any increment is the previous release; the front-end packages hold no state.
