// Package tunnel labels tunnel traffic for counting (requirement 7): it decides which programs
// carry a tunnel (a program holding a tun device, such as tailscaled, wireguard-go, boringtun or
// openvpn, and the programs the operator lists) and which of a carrier's flows are the tunnel's
// encrypted transport, so that clients can count tunnelled traffic once. The label is meant for
// the table, the events, the status and the clients. Nothing in this package decides, and the
// daemon must not feed a class into a rule lookup or a verdict (7.7): a rule applies to transport
// as to any other connection. The package imports nothing from the rules or BPF side, directly
// or through another package (imports_test.go checks the whole dependency graph).
//
// carriers.go: the state of one scan (Scan), the class of a flow (State.Classify) and the facts
// for the status (State.Facts). proc.go is the real process-table reader behind the Sources
// seam, netns.go its namespace check of a tun descriptor (OpenHolder), resolve.go the real
// Identity and Resolve, list.go the operator's list of further carriers.
//
// Privilege: the real reader takes a tun descriptor as evidence only after OpenHolder's check
// finds its device in the daemon's own network namespace, which needs ptrace access to the
// holder and CAP_NET_ADMIN (netns.go). An unprivileged daemon in the host's namespaces recognises no tun
// holder; only listed programs are carriers then.
//
// Fail-safe implications: none on kernel egress; the package reads /proc and one file and
// writes nothing. Doubt makes a flow ordinary, because hiding real traffic from the totals is
// the worse error: a nil state, an unreadable process table, the processes a slow read did not
// reach, a process whose identity or path cannot be read, a listed path that does not resolve
// in the daemon's mount namespace without symlinks to the process's executable (and, for a
// name entry, to a Sealed file), a tun device in another network namespace or one the check
// cannot see, an invalid path or interface name, and an address that is not a global unicast
// address outside the local network all classify as Ordinary.
package tunnel

import (
	"errors"
	"net/netip"
	"slices"
	"syscall"

	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/contract"
)

// Class is what a flow is for counting.
type Class string

const (
	// Ordinary is a flow that is not Transport, such as a carrier's DNS and STUN, its TCP
	// (unless the list marks it tcp) and what it sends to the local network (7.8).
	Ordinary Class = ""
	// Transport is a carrier's encapsulated traffic to a tunnel peer (7.1).
	Transport Class = "transport"
)

// The destination ports on which a carrier's flow is not transport (7.8): DNS, and STUN, which
// Tailscale's magicsock sends to DERP servers from the same UDP socket as its WireGuard packets.
// The two leave one socket, so the destination port is what tells them apart: a peer's endpoint
// is the port its own socket was given (41641 by default, or a NAT's mapping), STUN servers
// listen on 3478. A peer whose endpoint is 3478 is then ordinary, the safe side.
const (
	dnsPort  = 53
	stunPort = 3478
)

// Exe is an executable's identity as the kernel reports it on an event: inode and the
// superblock's device in the kernel's encoding (major << 20 | minor). Its fields match the
// rules package's ExeKey, so the daemon converts with tunnel.Exe(key). It is a type of its own,
// so passing it where a rule lookup wants a key takes an explicit conversion; what keeps a class
// out of verdicts is that nothing in the daemon may read one for a verdict (7.7).
type Exe struct {
	Ino uint64
	Dev uint32
}

// Flow is the part of one egress event the classification reads.
type Flow struct {
	Exe   Exe
	Pid   uint32     // the process (thread group) id the event carries
	Addr  netip.Addr // the destination
	Proto uint8      // IP protocol number: 6 TCP, 17 UDP
	Port  uint16     // the destination port, host byte order
}

// Process is one live process as a read of the process table saw it.
type Process struct {
	Pid  uint32
	Path string   // the executable's path as /proc/<pid>/exe reads
	Tun  []string // the interfaces of the tun devices the process holds
}

// Sources are the seams of one scan; tests pass fixtures. Table is ProcTable in the daemon,
// Identity is ProcIdentity (the key of a process's executable), Resolve is ResolvePlain (what
// the daemon's mount namespace shows at a path, refusing a symlink in any component). Identity
// is asked only for a process that holds a tun device or that the list names, Resolve only for
// one the list names.
type Sources struct {
	Table    func() ([]Process, error)
	Identity func(Process) (Exe, error)
	Resolve  func(path string) (Resolved, error)
}

// Resolved is what the daemon's mount namespace shows at a path.
type Resolved struct {
	Exe Exe
	// Sealed is a regular file owned by root, writable by neither group nor others, with one
	// link, on a mount without nosuid: another user's copy or hard link is not sealed, nor a
	// file on a mount a user made through udisks or FUSE; a file on a mount root made without
	// nosuid is taken as it shows (resolve.go, sealed).
	Sealed bool
}

// carrier is what one scan knows of one executable.
type carrier struct {
	path    string
	holders map[uint32]bool // the pids that held a tun device during the scan
	listed  bool            // named in the operator's list: every process of it carries
	tcp     bool            // the list extends its transport to TCP
}

// State is the result of one scan. It is immutable after Scan returns, so the daemon can
// share it through an atomic pointer. A nil *State is valid and knows no carrier.
type State struct {
	carriers map[Exe]*carrier
	facts    Facts
}

// Facts are what the status shows of a scan.
type Facts struct {
	Carriers   []string // the executable paths of the carriers, sorted, without duplicates
	Interfaces []string // the interfaces of the tun devices they hold, sorted, without duplicates
	Problems   []string // why evidence was ignored: the list file, its lines, the table read
	Partial    bool     // the table read stopped early (ErrPartial): carriers after that point are missing
}

// Scan reads the process table once and builds the state: a process that holds a tun device
// is a carrier for its own pid, a process whose executable the list names is a carrier for
// every process of that executable. A failed table read leaves no carrier and adds a problem;
// a read that stopped early (ErrPartial) keeps what it found, each with its full evidence, and
// marks the facts Partial.
//
// A listed match counts only when the process's exe path, resolved in the daemon's mount
// namespace without following a symlink in any component, is the process's executable (the
// same key), and for a name entry only when that file is also Sealed. A process can make its exe
// link read a path of its choosing by mounting a file over it in a mount namespace of its own;
// the path then resolves here to another file or through a symlink, and the process is not
// listed; a program it named like a name entry is listed only if Sealed. Path entries that do
// not resolve, and name entries refused for want of a seal, are problems (listcheck.go).
func Scan(src Sources, list List) *State {
	contract.Require(src.Table != nil && src.Identity != nil && src.Resolve != nil, "tunnel.Scan: incomplete sources")
	s := &State{carriers: map[Exe]*carrier{}}
	problems := slices.Clone(list.Problems)
	procs, err := src.Table()
	partial := errors.Is(err, ErrPartial)
	switch {
	case partial:
		problems = append(problems, "process table "+err.Error())
	case err != nil:
		problems = append(problems, "process table not read: "+err.Error())
		procs = nil
	}
	found := notes{}
	checkPaths(list, src.Resolve, found)
	ifaces := []string{}
	for _, p := range procs {
		ifaces = append(ifaces, s.add(p, list, src, found)...)
	}
	s.facts = s.collect(ifaces, append(problems, found.sorted()...))
	s.facts.Partial = partial
	return s
}

// add records p when it is a carrier and returns the interfaces it was recorded for.
func (s *State) add(p Process, list List, src Sources, found notes) []string {
	tun := validInterfaces(p.Tun)
	_, named := list.match(p.Path)
	if p.Pid == 0 || (len(tun) == 0 && !named) || !validPath(p.Path) {
		return nil
	}
	exe, err := src.Identity(p)
	if err != nil {
		return nil
	}
	tcp, listed := false, false
	if named {
		tcp, listed = listedAs(list, p.Path, exe, src.Resolve, found)
	}
	if len(tun) == 0 && !listed {
		return nil
	}
	s.record(exe, p, len(tun) > 0, listed, tcp)
	return tun
}

// record adds what p shows of the carrier exe.
func (s *State) record(exe Exe, p Process, holds, listed, tcp bool) {
	c := s.carriers[exe]
	if c == nil {
		c = &carrier{path: p.Path, holders: map[uint32]bool{}}
		s.carriers[exe] = c
	}
	c.listed = c.listed || listed
	c.tcp = c.tcp || tcp
	if holds {
		c.holders[p.Pid] = true
	}
}

// collect builds the facts once, so Facts needs no lock and no sort.
func (s *State) collect(ifaces, problems []string) Facts {
	paths := make([]string, 0, len(s.carriers))
	for _, c := range s.carriers {
		paths = append(paths, c.path)
	}
	slices.Sort(paths)
	slices.Sort(ifaces)
	return Facts{Carriers: slices.Compact(paths), Interfaces: slices.Compact(ifaces), Problems: problems}
}

// Classify is the class of one flow: Transport when its program is a carrier for its pid, the
// flow is UDP (or TCP for a program the list marks tcp), its port is neither 53 nor 3478, and its
// destination is a global unicast address outside the local network; Ordinary otherwise.
func (s *State) Classify(f Flow) Class {
	if s == nil {
		return Ordinary
	}
	c := s.carriers[f.Exe]
	if c == nil || !(c.listed || c.holders[f.Pid]) {
		return Ordinary
	}
	encapsulates := f.Proto == syscall.IPPROTO_UDP || (f.Proto == syscall.IPPROTO_TCP && c.tcp)
	if !encapsulates || excluded(f.Port) || !peer(f.Addr) {
		return Ordinary
	}
	return Transport
}

// excluded reports whether a destination port is one a carrier's flow is not transport on.
func excluded(port uint16) bool { return port == dnsPort || port == stunPort }

// peer reports whether an address can be a tunnel peer: global unicast and not on the local
// network as the clients define it (ask.Local, fail-safe 2's prefixes). Multicast, broadcast,
// loopback, link-local and unspecified addresses are not global unicast.
func peer(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	return a.IsValid() && a.IsGlobalUnicast() && !ask.Local(a)
}

// Facts returns the facts of the scan; the slices are copies the caller may keep.
func (s *State) Facts() Facts {
	if s == nil {
		return Facts{}
	}
	return Facts{Carriers: slices.Clone(s.facts.Carriers), Interfaces: slices.Clone(s.facts.Interfaces),
		Problems: slices.Clone(s.facts.Problems), Partial: s.facts.Partial}
}
