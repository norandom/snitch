package main

// socktable_fixture_test.go: the kernel's socket-diagnostics reply as LITERALS from
// include/uapi/linux/inet_diag.h, and the fixtures the socket-table tests and the fuzz target
// are built from. Nothing here reads the reader's own constants (socktable.go): the reader's
// offsets, lengths, byte orders and state values are what the tests pin, and a constant that
// drifts there must fail them rather than drift with its fixture.

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// The kernel's reply, from include/uapi/linux/inet_diag.h, as the fixtures are built and the
// expectations written:
//
//	struct inet_diag_msg {          /* 72 bytes: 4 + 48 + 20 */
//		__u8 idiag_family;            /*  0 */
//		__u8 idiag_state;             /*  1: sk_state (tcp_states.h); ESTABLISHED 1, LISTEN 10 */
//		__u8 idiag_timer;             /*  2 */
//		__u8 idiag_retrans;           /*  3 */
//		struct inet_diag_sockid id;   /*  4: idiag_sport 4 and idiag_dport 6 in network byte
//		                                 order; idiag_src[4] 8; idiag_dst[4] 24; idiag_if 40;
//		                                 idiag_cookie[2] 44: the low half, then the high */
//		__u32 idiag_expires;          /* 52 */
//		__u32 idiag_rqueue;           /* 56 */
//		__u32 idiag_wqueue;           /* 60 */
//		__u32 idiag_uid;              /* 64 */
//		__u32 idiag_inode;            /* 68 */
//	};
//
// The request's state mask uses the same two numbers, 1<<1 | 1<<10.

// kernelSocket is an inet_diag_msg field by field; bytes writes it at the literal offsets. A
// fixture sets every field to a value of its own, so a reader at a wrong offset reads another
// field's value and fails its expectation, never a zero that happens to fit.
type kernelSocket struct {
	cookie                                uint64
	sport, dport                          uint16
	state, timer, retrans                 uint8
	src, dst                              [4]uint32
	ifindex, expires, rqueue, wqueue, uid uint32
	inode                                 uint32
}

func (s kernelSocket) bytes() []byte {
	m := make([]byte, 72)
	m[0], m[1], m[2], m[3] = 2 /* AF_INET */, s.state, s.timer, s.retrans
	binary.BigEndian.PutUint16(m[4:6], s.sport) // htons in the kernel
	binary.BigEndian.PutUint16(m[6:8], s.dport)
	word := func(off int, v uint32) { binary.NativeEndian.PutUint32(m[off:off+4], v) }
	for i, w := range s.src {
		word(8+4*i, w)
	}
	for i, w := range s.dst {
		word(24+4*i, w)
	}
	word(40, s.ifindex)
	word(44, uint32(s.cookie))     // idiag_cookie[0]: the low half
	word(48, uint32(s.cookie>>32)) // idiag_cookie[1]: the high half
	word(52, s.expires)
	word(56, s.rqueue)
	word(60, s.wqueue)
	word(64, s.uid)
	word(68, s.inode)
	return m
}

// socket is a fixture socket: the three fields the join reads as given, and every other field
// a value of its own (a timer, queues, uid 1000 and an inode, as a real message carries them).
func socket(cookie uint64, sport uint16, state uint8) []byte {
	return kernelSocket{cookie: cookie, sport: sport, dport: 443, state: state, timer: 2, retrans: 1,
		src: [4]uint32{0x2e6e4d64}, dst: [4]uint32{0x420a1252}, ifindex: 1, expires: 600,
		rqueue: 700, wqueue: 800, uid: 1000, inode: 9000}.bytes()
}

// captured is a real message as strace showed it in ss's dump on the dev host (kernel 7.3): an
// established socket of uid 1000 with its keepalive timer. The fields are strace's decoding, a
// reader independent of this one; the bytes are laid out at the literal offsets. (The message
// also carried 28 bytes of attributes past the 72; the reader never looks there.)
func captured() kernelSocket {
	return kernelSocket{cookie: 255212, sport: 43386, dport: 443, state: 1, timer: 2,
		src: [4]uint32{addrWord("100.77.110.46")}, dst: [4]uint32{addrWord("104.18.10.66")},
		expires: 5246, uid: 1000, inode: 5246512}
}

// addrWord is an IPv4 address as the kernel stores it in idiag_src: its four bytes in memory
// order, read as the host's word.
func addrWord(ip string) uint32 { return binary.NativeEndian.Uint32(net.ParseIP(ip).To4()) }

// nlmsg frames payload in a netlink message header (struct nlmsghdr: the length at 0, the type
// at 4, the flags at 6; 16 bytes), padded to four bytes as the kernel does.
func nlmsg(typ uint16, payload []byte) []byte {
	b := make([]byte, ((16+len(payload))+3)&^3)
	binary.NativeEndian.PutUint32(b[0:4], uint32(16+len(payload)))
	binary.NativeEndian.PutUint16(b[4:6], typ)
	binary.NativeEndian.PutUint16(b[6:8], 2) // NLM_F_MULTI
	copy(b[16:], payload)
	return b
}

// socketMsg is one socket's message; dump is a finished dump of the given sockets.
func socketMsg(m []byte) []byte { return nlmsg(unix.SOCK_DIAG_BY_FAMILY, m) }

func dump(msgs ...[]byte) []byte {
	var b []byte
	for _, m := range msgs {
		b = append(b, socketMsg(m)...)
	}
	return append(b, nlmsg(unix.NLMSG_DONE, nil)...)
}

// refusal is a datagram the kernel never sends, by name.
type refusal struct {
	name string
	raw  []byte
}

// refusals are the datagrams the kernel never sends; each one must be refused whole.
func refusals() []refusal {
	code := -int32(unix.EPERM) // the kernel's errno as it answers: a negative int
	refusalBytes := binary.NativeEndian.AppendUint32(nil, uint32(code))
	whole := socketMsg(socket(1, 22, 1))
	badLen := func(n uint32) []byte { // a whole message whose header lies about its length
		b := bytes.Clone(whole)
		binary.NativeEndian.PutUint32(b[0:4], n)
		return b
	}
	return []refusal{
		{"len below min", badLen(8)}, {"len over end", badLen(200)}, {"cut message", whole[:len(whole)-10]},
		{"msg of 71 bytes", socketMsg(socket(1, 22, 1)[:71])}, {"other type", nlmsg(unix.NLMSG_NOOP, nil)},
		{"error", nlmsg(unix.NLMSG_ERROR, refusalBytes)}, {"error no code", nlmsg(unix.NLMSG_ERROR, nil)},
	}
}

// refuses asserts that raw is refused: an error, not done, and no row decoded.
func refuses(t *testing.T, name string, raw []byte) {
	t.Helper()
	st := newSockTable()
	if done, err := parseDump(raw, st.add); err == nil || done || len(st.tcp) != 0 {
		t.Errorf("%s: done %v err %v sockets %d, want an error and nothing decoded", name, done, err, len(st.tcp))
	}
}

// dumpSeeds are the datagrams the fuzz target starts from: the fixtures and every refusal.
func dumpSeeds() [][]byte {
	seeds := [][]byte{dump(socket(1, 22, 1), socket(2, 40001, 1), socket(3, 22, 10)), socketMsg(captured().bytes()),
		append(socketMsg(socket(0x1_0000_0002, 22, 1)), 0, 0), nil, {0, 1, 2},
		append(socketMsg(socket(4, 22, 1)), socket(5, 22, 1)[:71]...)}
	for _, c := range refusals() {
		seeds = append(seeds, c.raw)
	}
	return seeds
}
