package tunnel

import (
	"errors"
	"net/netip"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// sendLookup sends a route request for 127.0.0.1 on fd and returns its sequence number.
func sendLookup(t *testing.T, fd int) uint32 {
	t.Helper()
	seq := nlSeq.Add(1)
	req := routeRequest(netip.MustParseAddr("127.0.0.1").AsSlice(), unix.AF_INET, seq)
	must(t, unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}))
	return seq
}

// TestReceiveRefusesACutReply: a reply larger than the buffer (MSG_TRUNC) is an error, not the
// part that fitted.
func TestReceiveRefusesACutReply(t *testing.T) {
	fd, err := openNetlink(0, lookupWait)
	must(t, err)
	defer func() { _ = unix.Close(fd) }()
	sendLookup(t, fd)
	if b, err := receive(fd, make([]byte, 20)); !errors.Is(err, errReply) {
		t.Errorf("a cut reply gave %d bytes, %v; want errReply", len(b), err)
	}
}

// TestSendToAnotherSocketNeedsCapNetAdmin: on the running kernel, a process without CAP_NET_ADMIN
// cannot send to another NETLINK_ROUTE socket, so an unprivileged process cannot forge a reply.
func TestSendToAnotherSocketNeedsCapNetAdmin(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root the send is allowed; the private-namespace helper checks the receive side")
	}
	to, from := portOf(t), portOf(t)
	sa, err := unix.Getsockname(to)
	must(t, err)
	err = unix.Sendto(from, request(unix.RTM_NEWROUTE, 0, 1), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Pid: sa.(*unix.SockaddrNetlink).Pid})
	if !errors.Is(err, unix.EPERM) {
		t.Errorf("an unprivileged send to another route socket gave %v, want EPERM", err)
	}
}

// portOf opens a lookup socket that the test closes at its end.
func portOf(t *testing.T) int {
	t.Helper()
	fd, err := openNetlink(0, lookupWait)
	must(t, err)
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

// TestDrainReportsAReadError: a read that fails other than with EAGAIN reports a change, so a
// watcher in doubt empties the cache.
func TestDrainReportsAReadError(t *testing.T) {
	if !drain(-1, make([]byte, 16)) {
		t.Error("a failed read (EBADF) reported no change")
	}
	fd, err := openNetlink(0, 0)
	must(t, err)
	defer func() { _ = unix.Close(fd) }()
	if drain(fd, make([]byte, 16)) {
		t.Error("an empty queue reported a change")
	}
}
