package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/norandom/snitch/internal/api"
)

// desktop-split 2.3: the socket table's join and its reader over the kernel's layout. The
// fixtures come from socktable_fixture_test.go, in literals; a moved cookie, state, port or
// message length fails these tests without the real table or ss. (The test reading the real
// table is socktable_host_test.go; its cross-check against ss needs iproute2, which CI's image
// does not ship.)

// The join (Req 5.3): established on a port something listens on is inbound; listening, any
// other state, a port nobody listens on, and a socket the dump does not list are earlier. What
// the reader kept of the sockets is the fixture's own fields, so a moved cookie, state or port
// answers with other values; a message under 72 bytes refuses the dump whole.
func TestSockTableOrigin(t *testing.T) {
	st := newSockTable()
	if done, err := parseDump(dump(socket(1, 22, 1), socket(2, 40001, 1), socket(3, 22, 10), socket(4, 51000, 4),
		socket(5, 22, 8), socket(1<<40+7, 443, 1), socket(8, 443, 10)), st.add); err != nil || !done {
		t.Fatalf("the dump: done %v, %v", done, err)
	}
	for cookie, want := range map[uint64]string{1: api.OriginInbound, 1<<40 + 7: api.OriginInbound, 2: api.OriginEarlier,
		3: api.OriginEarlier, 4: api.OriginEarlier, 5: api.OriginEarlier, 99: api.OriginEarlier} {
		if got := st.origin(cookie); got != want {
			t.Errorf("cookie %d: %s, want %s", cookie, got, want)
		}
	}
	if len(st.tcp) != 7 || len(st.listening) != 2 {
		t.Fatalf("seven sockets by cookie and two listening ports: %+v %v", st.tcp, st.listening)
	}
	keptAs(t, st, map[uint64]sockRow{1: {cookie: 1, localPort: 22, state: 1}, 2: {cookie: 2, localPort: 40001, state: 1},
		1<<40 + 7: {cookie: 1<<40 + 7, localPort: 443, state: 1}, 3: {cookie: 3, localPort: 22, state: 10}}, 7)
	// a message under 72 bytes is not a socket: the dump that carries one is refused whole
	short := append(socketMsg(socket(9, 22, 1)), socketMsg(socket(10, 22, 1)[:71])...)
	if done, err := parseDump(short, st.add); err == nil || done || len(st.tcp) != 8 {
		t.Fatalf("a 71-byte message in a dump: done %v, %v, %d sockets kept", done, err, len(st.tcp))
	}
}

// The request is what the kernel accepts and iproute2 sends in shape: 72 bytes,
// SOCK_DIAG_BY_FAMILY as a dump, inet_diag_req_v2 {family at 0, TCP at 1, the state mask at 4:
// ESTABLISHED and LISTEN only} and the rest zero.
func TestDiagRequestAsksForEstablishedAndListeningTCPSockets(t *testing.T) {
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		b := diagRequest(family)
		if len(b) != 72 || binary.NativeEndian.Uint32(b[0:4]) != 72 || b[16] != family || b[17] != 6 /* IPPROTO_TCP */ ||
			binary.NativeEndian.Uint32(b[20:24]) != 1<<1|1<<10 {
			t.Fatalf("family %d: % x", family, b)
		}
		if typ, flags := binary.NativeEndian.Uint16(b[4:6]), binary.NativeEndian.Uint16(b[6:8]); typ != 20 /* SOCK_DIAG_BY_FAMILY */ ||
			flags != 0x301 /* REQUEST | DUMP */ || !allZero(b[24:]) {
			t.Fatalf("family %d: type %d flags %x tail % x", family, typ, flags, b[24:])
		}
	}
}

func allZero(b []byte) bool { return bytes.Equal(b, make([]byte, len(b))) }

// Each message's fields come back as the kernel wrote them: the port in network byte order
// (43386 would read 47785 the other way), the cookie's low half first (the halves of 1<<32+3
// swapped would be another socket), here from a message captured on the host, a fixture and
// one with distinct halves; one datagram holds several messages and ends in NLMSG_DONE, a dump
// may come in several datagrams, padding after the last message is ignored, and a message
// under 72 bytes before NLMSG_DONE refuses the dump instead of closing it.
func TestParseDumpDecodesSocketsAndStopsAtDone(t *testing.T) {
	st := newSockTable()
	first := append(socketMsg(socket(0x1_0000_0002, 22, 1)), socketMsg(captured().bytes())...)
	first = append(first, 0, 0) // 2 bytes of padding after the last message
	if done, err := parseDump(first, st.add); err != nil || done {
		t.Fatalf("a datagram without NLMSG_DONE: done %v, %v", done, err)
	}
	last := append(socketMsg(socket(1<<32+3, 443, 10)), nlmsg(unix.NLMSG_DONE, nil)...)
	if done, err := parseDump(last, st.add); err != nil || !done {
		t.Fatalf("the datagram that closes the dump: done %v, %v", done, err)
	}
	want := map[uint64]sockRow{0x1_0000_0002: {cookie: 0x1_0000_0002, localPort: 22, state: 1},
		255212: {cookie: 255212, localPort: 43386, state: 1}, 1<<32 + 3: {cookie: 1<<32 + 3, localPort: 443, state: 10}}
	keptAs(t, st, want, 3)
	if len(st.listening) != 1 {
		t.Fatalf("listening ports %v, want 443 alone", st.listening)
	}
	notDone(t, "a 71-byte inet_diag_msg before NLMSG_DONE",
		append(socketMsg(socket(4, 22, 1)), socketMsg(socket(5, 22, 1)[:71])...), st.add)
}

// keptAs asserts that the table holds total sockets and that each of the given rows is kept as
// the kernel wrote it, field for field.
func keptAs(t *testing.T, st sockTable, want map[uint64]sockRow, total int) {
	t.Helper()
	if len(st.tcp) != total {
		t.Fatalf("%d sockets kept (%+v), want %d", len(st.tcp), st.tcp, total)
	}
	for cookie, row := range want {
		if got := st.tcp[cookie]; got != row {
			t.Errorf("cookie %d kept as %+v, want %+v", cookie, got, row)
		}
	}
}

// notDone asserts that a datagram ending in NLMSG_DONE is refused instead of closed.
func notDone(t *testing.T, what string, raw []byte, add func(sockRow)) {
	t.Helper()
	if done, err := parseDump(append(raw, nlmsg(unix.NLMSG_DONE, nil)...), add); err == nil || done {
		t.Fatalf("%s: done %v, %v, want an error", what, done, err)
	}
}

// What the kernel never says is an error that ends the dump, never a half table: a header or
// message that does not fit, an inet_diag_msg under its 72 bytes, a type the request did not
// ask for, and the kernel's own NLMSG_ERROR with its errno. The boundary is exact: 72 bytes is
// a message and decodes to the fixture's fields; what came before a refused message stays and
// nothing after it is added.
func TestParseDumpRejectsWhatTheKernelDidNotSay(t *testing.T) {
	for _, c := range refusals() {
		refuses(t, c.name, c.raw)
	}
	code := -int32(unix.EPERM) // the kernel's errno as it answers: a negative int
	_, err := parseDump(nlmsg(unix.NLMSG_ERROR, binary.NativeEndian.AppendUint32(nil, uint32(code))), func(sockRow) {})
	if !errors.Is(err, unix.EPERM) || !strings.Contains(err.Error(), "sock_diag") {
		t.Errorf("the kernel's refusal: %v, want EPERM under sock_diag", err)
	}
	st := newSockTable()
	if done, err := parseDump(socketMsg(socket(1, 22, 1)), st.add); err != nil || done || st.tcp[1] != (sockRow{cookie: 1, localPort: 22, state: 1}) {
		t.Fatalf("72 bytes is a message: done %v, %v, kept %+v", done, err, st.tcp)
	}
	mixed := append(socketMsg(socket(4, 22, 1)), socketMsg(socket(5, 22, 1)[:71])...)
	mixed = append(mixed, socketMsg(socket(6, 22, 1))...)
	if done, err := parseDump(mixed, st.add); err == nil || done || len(st.tcp) != 2 {
		t.Fatalf("a refused message ends the dump: done %v, %v, kept %+v", done, err, st.tcp)
	}
}

// The reader sends the request, then receives datagrams until the kernel's NLMSG_DONE,
// whether the dump comes in one datagram or several (netlink never splits a message).
func TestDumpFamilyReadsUntilDone(t *testing.T) {
	raw := dump(socket(1, 22, 1), socket(2, 40001, 1))
	half := 16 + 72 // after the first message
	sent := 0
	send := func([]byte) error { sent++; return nil }
	for name, parts := range map[string][][]byte{"one datagram": {raw}, "two datagrams": {raw[:half], raw[half:]}} {
		var got []sockRow
		recv := func(b []byte) (int, error) { // hands out one datagram per receive
			n := copy(b, parts[0])
			parts = parts[1:]
			return n, nil
		}
		if err := dumpFamily(diagRequest(unix.AF_INET), send, recv, func(s sockRow) { got = append(got, s) }); err != nil || len(got) != 2 {
			t.Errorf("%s: %d sockets, %v, want 2", name, len(got), err)
		}
	}
	if sent != 2 {
		t.Fatalf("one request per dump, sent %d", sent)
	}
}

// A send or a receive that fails is its error, and a dump over the size cap is refused rather
// than read whole.
func TestDumpFamilyFailures(t *testing.T) {
	noop, boom := func(sockRow) {}, errors.New("EIO")
	never := func([]byte) (int, error) { return 0, boom }
	if err := dumpFamily(nil, func([]byte) error { return boom }, never, noop); !errors.Is(err, boom) {
		t.Fatalf("a failed send: %v", err)
	}
	if err := dumpFamily(nil, func([]byte) error { return nil }, never, noop); !errors.Is(err, boom) {
		t.Fatalf("a failed receive: %v", err)
	}
	one := socketMsg(socket(1, 22, 1))
	var stream []byte // whole datagrams of valid messages that never end with NLMSG_DONE
	for len(stream)+len(one) <= diagBufSize {
		stream = append(stream, one...)
	}
	endless := func(b []byte) (int, error) { return copy(b, stream), nil }
	if err := dumpFamily(nil, func([]byte) error { return nil }, endless, noop); err == nil || !strings.Contains(err.Error(), "size cap") {
		t.Fatalf("a dump over the cap: %v", err)
	}
}
