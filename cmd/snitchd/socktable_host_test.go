package main

import (
	"errors"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/norandom/snitch/internal/api"
)

// desktop-split 2.3: the real socket-table reader, as this user. The layout itself is pinned
// by socktable_test.go in literals; this test proves the request against a real kernel and,
// where iproute2 is installed, the cookies against ss's own reading of the same messages.

// The real reader as this user, without privileges: a TCP pair this test opens on loopback is
// in the dump; the listener makes its port a listening one; the side that accepted is
// established on it (inbound by the join), the side that connected is not (earlier). Skipped
// where the kernel refuses the diagnostics socket (a sandbox without NETLINK_SOCK_DIAG).
func TestHostSocketTableReadsTheHostsTCPSockets(t *testing.T) {
	lport, aport, cport, closePair := loopbackPair(t)
	defer closePair()
	st, err := hostSocketTable()
	if err != nil {
		if refused(err) {
			t.Skipf("netlink socket diagnostics are refused here: %v", err)
		}
		t.Fatalf("the dump: %v", err)
	}
	if !st.listening[lport] || len(st.tcp) < 3 {
		t.Fatalf("the listener's port %d is not listening, or fewer than three sockets: %d sockets %v",
			lport, len(st.tcp), st.listening)
	}
	server, client := pairCookies(st, aport, cport)
	if server == 0 || client == 0 {
		t.Fatalf("the pair's cookies: accepted %d, connected %d (ports %d %d)", server, client, aport, cport)
	}
	if st.origin(server) != api.OriginInbound || st.origin(client) != api.OriginEarlier {
		t.Fatalf("the accepted side is %s and the connected side %s", st.origin(server), st.origin(client))
	}
	agreeWithSS(t, "accepted", server, aport)
	agreeWithSS(t, "connected", client, cport)
}

// loopbackPair opens a TCP connection this test owns on loopback and returns its three
// sockets' ports: the listener's, the accepted side's and the connected side's.
func loopbackPair(t *testing.T) (listener, accepted, connected uint16, close func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback TCP here: %v", err)
	}
	cl, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	sr, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return uint16(ln.Addr().(*net.TCPAddr).Port), uint16(sr.LocalAddr().(*net.TCPAddr).Port),
		uint16(cl.LocalAddr().(*net.TCPAddr).Port), func() {
			sr.Close()
			cl.Close()
			ln.Close()
		}
}

// pairCookies are the dump's cookies of the established sockets with the given local ports.
func pairCookies(st sockTable, accepted, connected uint16) (server, client uint64) {
	for c, s := range st.tcp {
		switch {
		case s.localPort == accepted && s.state == 1: // TCP_ESTABLISHED, as the kernel numbers it
			server = c
		case s.localPort == connected && s.state == 1:
			client = c
		}
	}
	return server, client
}

// refused reports whether the kernel or the sandbox refuses the diagnostics socket itself.
func refused(err error) bool {
	return errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPROTONOSUPPORT)
}

// agreeWithSS checks, where iproute2 is installed, that its reading of the same inet_diag_msg
// gives the same cookie: a second reader for the offsets, beside the literal fixtures.
func agreeWithSS(t *testing.T, side string, cookie uint64, port uint16) {
	t.Helper()
	if want, ok := ssCookie(t, port); ok && want != cookie {
		t.Errorf("the %s side's cookie is %d, ss reads %d for the same socket", side, cookie, want)
	}
}

// ssCookie is the cookie iproute2's `ss -e` prints (sk:<hex>) for the established socket whose
// local address is 127.0.0.1:port: an independent reading of the same inet_diag_msg. ok is
// false where ss is not installed or shows no such socket.
func ssCookie(t *testing.T, port uint16) (uint64, bool) {
	t.Helper()
	ss, err := exec.LookPath("ss")
	if err != nil {
		return 0, false
	}
	out, err := exec.Command(ss, "-tane").Output()
	if err != nil {
		t.Fatalf("ss: %v", err)
	}
	local := "127.0.0.1:" + strconv.Itoa(int(port))
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) < 5 || f[0] != "ESTAB" || f[3] != local {
			continue
		}
		for _, w := range f[4:] {
			if c, ok := strings.CutPrefix(w, "sk:"); ok {
				v, err := strconv.ParseUint(c, 16, 64)
				if err != nil {
					t.Fatalf("ss: %q: %v", w, err)
				}
				return v, true
			}
		}
	}
	return 0, false
}
