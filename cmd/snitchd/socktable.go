// socktable.go: the host's own TCP socket table, read over netlink (desktop-split 5.4, task
// 2.3). It is the join that tells the owner of a socket the daemon never saw connect inbound
// from earlier (owners.go).
//
// Why netlink and not /proc or the owner's pid. A socket's cookie, the key bytes are counted
// under, is not its inode: the kernel generates it from a per-network counter, so it cannot be
// looked up in /proc/net/tcp; and a process that both accepts and connects has sockets of both
// kinds, so its pid alone cannot say which a socket is. The kernel's socket diagnostics
// (NETLINK_SOCK_DIAG, SOCK_DIAG_BY_FAMILY, the inet_diag_req_v2 request for AF_INET and
// AF_INET6 over TCP, a dump of the ESTABLISHED and LISTEN sockets) answer with one
// inet_diag_msg per socket that carries that same cookie (idiag_cookie), the socket's state
// and its local port. From the dump the reader builds the sockets by cookie and the set of
// local ports something listens on.
//
// Fail-safe implications. The reader only reads which sockets exist: nothing here decides on a
// connection or a packet (fail-safe 1 is about deciding, not seeing), writes nothing to the
// kernel and holds no lock. Every failure is an error to the caller, which skips its lookup
// run: a cookie then waits for the next tick and is never labelled on a guess. A dump is
// bounded in time (one receive waits at most diagTimeout) and in size (sockTableCap), so a
// kernel that does not end its answer cannot hang or grow the daemon. Works for any user for
// every socket in the network namespace; the daemon runs as root.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"

	"github.com/norandom/snitch/internal/api"
)

// idiag_state is the socket's sk_state (include/net/tcp_states.h). x/sys/unix names only the
// BPF enum, whose numbers differ, so the two states the join reads are here.
const (
	tcpEstablished = 1
	tcpListen      = 10
)

const (
	diagMsgLen    = 72 // sizeof(struct inet_diag_msg)
	diagStateOff  = 1  // idiag_state
	diagSportOff  = 4  // idiag_sport, network byte order; the inet_diag_sockid starts here
	diagCookieOff = 44 // idiag_cookie[0] is the low half of the cookie, [1] the high half
	// diagReqLen is the payload the kernel accepts, the size of its own check (a shorter
	// request is refused with EINVAL, seen on 7.3; iproute2 sends this size too): the 8-byte
	// head of inet_diag_req_v2 (sdiag_family, sdiag_protocol, idiag_ext, pad, idiag_states)
	// and a whole 48-byte inet_diag_sockid, the address filter, left zero.
	diagReqLen = 56
	// diagTimeout bounds one wait for the kernel; diagBufSize is one receive; sockTableCap
	// bounds one dump in bytes.
	diagTimeout  = 2 * time.Second
	diagBufSize  = 64 << 10
	sockTableCap = 16 << 20
)

// sockRow is one TCP socket of a dump: what the join reads of it.
type sockRow struct {
	cookie    uint64
	localPort uint16
	state     uint8
}

// sockTable is one dump of the host's established and listening TCP sockets: the sockets by
// cookie and the local ports a socket listens on.
type sockTable struct {
	tcp       map[uint64]sockRow
	listening map[uint16]bool
}

func newSockTable() sockTable {
	return sockTable{tcp: map[uint64]sockRow{}, listening: map[uint16]bool{}}
}

func (t *sockTable) add(s sockRow) {
	t.tcp[s.cookie] = s
	if s.state == tcpListen {
		t.listening[s.localPort] = true
	}
}

// origin tells how the socket behind cookie came to exist (Req 5.3, design "Naming a socket
// nobody saw connect"): an established TCP socket whose local port something listens on is the
// reply side of a connection a peer opened (inbound); every other socket the iterator finds
// existed before the daemon started (earlier), a socket this dump did not list included: the
// request asks for the established and listening sockets only, and any other state is earlier
// by the task's definition.
func (t sockTable) origin(cookie uint64) string {
	s, listed := t.tcp[cookie]
	if listed && s.state == tcpEstablished && t.listening[s.localPort] {
		return api.OriginInbound
	}
	return api.OriginEarlier
}

// hostSocketTable is the real reader: a dump of the IPv4 sockets, then one of the IPv6
// sockets (established and listening), on one netlink socket.
func hostSocketTable() (sockTable, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return sockTable{}, err
	}
	defer func() { _ = unix.Close(fd) }()
	tv := unix.NsecToTimeval(diagTimeout.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return sockTable{}, err
	}
	t := newSockTable()
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		if err := dumpFamily(diagRequest(family), sendNetlink(fd), recvNetlink(fd), t.add); err != nil {
			return sockTable{}, fmt.Errorf("tcp sockets: %w", err)
		}
	}
	return t, nil
}

func sendNetlink(fd int) func([]byte) error {
	return func(b []byte) error {
		return unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
	}
}

func recvNetlink(fd int) func([]byte) (int, error) {
	return func(b []byte) (int, error) {
		n, _, err := unix.Recvfrom(fd, b, 0)
		return n, err
	}
}

// diagRequest is the netlink message asking for one family's TCP sockets in the two states the
// join reads: SOCK_DIAG_BY_FAMILY as a dump, with inet_diag_req_v2 {sdiag_family, IPPROTO_TCP,
// idiag_ext 0, pad, idiag_states = 1<<TCP_ESTABLISHED | 1<<TCP_LISTEN} and a zero sockid. A
// socket in any other state is earlier
// by the task's definition, so it need not travel: on a busy host TIME_WAIT and the rest are
// most of the table, and a dump over the size cap would skip every lookup.
func diagRequest(family uint8) []byte {
	b := make([]byte, unix.NLMSG_HDRLEN+diagReqLen)
	binary.NativeEndian.PutUint32(b[0:4], uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:6], unix.SOCK_DIAG_BY_FAMILY)
	binary.NativeEndian.PutUint16(b[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	h := unix.NLMSG_HDRLEN
	b[h], b[h+1] = family, unix.IPPROTO_TCP
	binary.NativeEndian.PutUint32(b[h+4:h+8], 1<<tcpEstablished|1<<tcpListen) // idiag_states
	return b
}

// dumpFamily sends the request and reads the answer until the kernel's NLMSG_DONE, handing
// every socket to add. A receive that fails ends the dump with its error (a kernel that does
// not answer fails at diagTimeout), and a dump over sockTableCap bytes is refused, not read.
func dumpFamily(req []byte, send func([]byte) error, recv func([]byte) (int, error), add func(sockRow)) error {
	if err := send(req); err != nil {
		return err
	}
	buf := make([]byte, diagBufSize)
	for total := 0; ; {
		n, err := recv(buf)
		if err != nil {
			return err
		}
		if total += n; total > sockTableCap {
			return errors.New("dump over the size cap")
		}
		done, err := parseDump(buf[:n], add)
		if err != nil || done {
			return err
		}
	}
}

// parseDump decodes one datagram of the answer: whole netlink messages, each a
// SOCK_DIAG_BY_FAMILY message holding an inet_diag_msg, closed by NLMSG_DONE (done is then
// true). Anything else is an error that ends the dump. Bytes after the last message, fewer
// than a header, are its padding.
func parseDump(b []byte, add func(sockRow)) (done bool, err error) {
	for len(b) >= unix.NLMSG_HDRLEN {
		n := int(binary.NativeEndian.Uint32(b[0:4]))
		if n < unix.NLMSG_HDRLEN || n > len(b) {
			return false, fmt.Errorf("netlink message of %d bytes in %d", n, len(b))
		}
		done, err := parseMessage(b[:n], add)
		if err != nil || done {
			return done, err
		}
		b = b[min((n+3)&^3, len(b)):] // messages are aligned to four bytes inside a datagram
	}
	return false, nil
}

// parseMessage handles one message by its type.
func parseMessage(msg []byte, add func(sockRow)) (bool, error) {
	switch binary.NativeEndian.Uint16(msg[4:6]) {
	case unix.NLMSG_DONE:
		return true, nil
	case unix.NLMSG_ERROR:
		return false, diagError(msg[unix.NLMSG_HDRLEN:])
	case unix.SOCK_DIAG_BY_FAMILY:
		return false, parseDiagMsg(msg[unix.NLMSG_HDRLEN:], add)
	}
	return false, fmt.Errorf("netlink message type %d in a socket dump", binary.NativeEndian.Uint16(msg[4:6]))
}

// parseDiagMsg decodes an inet_diag_msg: the state, the local port (network byte order) and
// the cookie (two host-order halves: the socket cookie the egress program counts under).
func parseDiagMsg(body []byte, add func(sockRow)) error {
	if len(body) < diagMsgLen {
		return fmt.Errorf("inet_diag_msg of %d bytes, want %d", len(body), diagMsgLen)
	}
	lo := binary.NativeEndian.Uint32(body[diagCookieOff : diagCookieOff+4])
	hi := binary.NativeEndian.Uint32(body[diagCookieOff+4 : diagCookieOff+8])
	add(sockRow{cookie: uint64(lo) | uint64(hi)<<32, localPort: binary.BigEndian.Uint16(body[diagSportOff : diagSportOff+2]),
		state: body[diagStateOff]})
	return nil
}

// diagError is the kernel's refusal (NLMSG_ERROR): its errno when the message carries one.
func diagError(body []byte) error {
	if len(body) >= 4 {
		if e := -int32(binary.NativeEndian.Uint32(body[:4])); e != 0 {
			return fmt.Errorf("sock_diag: %w", unix.Errno(e))
		}
	}
	return errors.New("sock_diag: refused")
}
