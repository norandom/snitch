// rtnetlink.go: the real readers behind RouteSources (task 5.2), over NETLINK_ROUTE sockets of the
// daemon's network namespace. None needs a privilege: a route lookup, a link dump and joining the
// route, rule and link notification groups are open to any user (ip route get, ip link, ip
// monitor; the tests run them as an ordinary user). A lookup and a dump take only replies whose
// sender is the kernel. Another process can send to a NETLINK_ROUTE socket only with CAP_NET_ADMIN
// in the namespace: the family is registered with NL_CFG_F_NONROOT_RECV alone, not
// NL_CFG_F_NONROOT_SEND (net/netlink/af_netlink.c, netlink_sendmsg and netlink_allowed, in v6.18
// source, verified in review); TestSendToAnotherSocketNeedsCapNetAdmin shows the refusal on the
// running kernel. The watcher counts any message as a change, which can only empty the cache.
//
// LookupRoute is the one the event path can reach, once per cache miss: six system calls (socket,
// setsockopt, bind, send, receive, close). The kernel answers RTM_GETROUTE inside the send without
// its routing lock: inet_rtm_getroute (net/ipv4/route.c) and inet6_rtm_getroute (net/ipv6/route.c)
// are registered with RTNL_FLAG_DOIT_UNLOCKED in v6.18 source, verified in review, not checked
// on the running kernel; so the receive finds the reply queued. The receive timeout bounds
// a reply that does not come: maxIntr receives of lookupWait each at most, 300 ms; a send or a
// socket call that blocks is not bounded by it. A watcher's Changed call, also on the event path,
// costs one receive that returns at once when nothing changed and up to maxDrain when something
// did. ReadLinks dumps links, which the kernel may serve under its routing lock, so the daemon
// calls it off the event pump (Routes.Refresh); one dump stops after dumpBudget or maxDump
// messages, checked between receives.
//
// Fail-safe implications: none on kernel egress; the readers send requests that read and change
// nothing. A failed lookup or link read is an error, which the route side answers as not inner;
// a failed watcher read reports a change; and every socket is closed before the reader returns
// (RouteChanges's by the close it returns).
package tunnel

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	lookupWait = 100 * time.Millisecond // the receive timeout of a route lookup
	dumpWait   = time.Second            // the receive timeout of each part of a link dump
	dumpBudget = 2 * time.Second        // one link dump, checked between receives
	maxReply   = 64 << 10               // bytes of one receive; a route reply is under 200
	maxDump    = 4096                   // messages of one link dump
	maxIntr    = 3                      // receives of one reply, after a signal interrupted one
	maxDrain   = 16                     // notifications read by one Changed call
)

// nlSeq numbers the requests, so a reply is matched to its request.
var nlSeq atomic.Uint32

// errDumpBound is a link dump longer than maxDump messages or dumpBudget.
var errDumpBound = fmt.Errorf("link dump longer than %d messages or %v", maxDump, dumpBudget)

// LookupRoute is the index of the interface the kernel routes a to, for a socket of the daemon's
// user with no mark, no bound interface and no source address. A v4-mapped address is looked up
// as IPv4. An unreachable or prohibited destination is the kernel's error.
func LookupRoute(a netip.Addr) (int32, error) {
	a = a.Unmap().WithZone("")
	if !a.IsValid() {
		return 0, errReply
	}
	family := uint8(unix.AF_INET6)
	if a.Is4() {
		family = unix.AF_INET
	}
	fd, err := openNetlink(0, lookupWait)
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(fd) }()
	seq := nlSeq.Add(1)
	if err := unix.Sendto(fd, routeRequest(a.AsSlice(), family, seq), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, err
	}
	b, err := receive(fd, make([]byte, maxReply))
	if err != nil {
		return 0, err
	}
	return parseRoute(b, seq, family)
}

// ReadLinks is the tunnel interfaces of the daemon's network namespace: the layer-3 tun devices
// and the kernel WireGuard devices, read by one link dump per kind.
func ReadLinks() ([]Link, error) {
	var out []Link
	for _, kind := range []string{KindTun, KindWireGuard} {
		got, err := dumpLinks(kind)
		if err != nil {
			return nil, fmt.Errorf("%s links: %w", kind, err)
		}
		out = append(out, got...)
	}
	return out, nil
}

func dumpLinks(kind string) ([]Link, error) {
	fd, err := openNetlink(0, dumpWait)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(fd) }()
	seq := nlSeq.Add(1)
	if err := unix.Sendto(fd, linkRequest(kind, seq), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	var out []Link
	buf := make([]byte, maxReply)
	deadline := time.Now().Add(dumpBudget)
	for seen := 0; seen < maxDump && time.Now().Before(deadline); {
		b, err := receive(fd, buf)
		if err != nil {
			return nil, err
		}
		got, done, n, err := parseLinks(b, seq)
		if err != nil {
			return nil, err
		}
		out, seen = append(out, got...), seen+n
		if done {
			return out, nil
		}
		if n == 0 {
			return nil, errReply
		}
	}
	return nil, errDumpBound
}

// RouteChanges opens a watcher of the route, rule and link notifications of the daemon's network
// namespace, for RouteSources.Changed. changed reads what is queued without waiting and reports
// true when it read a notification, when notifications were lost (the socket's queue overflowed)
// or when the read failed, so that every doubt empties the cache; after close it reports true.
func RouteChanges() (changed func() bool, closeFn func(), err error) {
	groups := uint32(0)
	for _, g := range []uint32{unix.RTNLGRP_LINK, unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV6_ROUTE,
		unix.RTNLGRP_IPV4_RULE, unix.RTNLGRP_IPV6_RULE} {
		groups |= 1 << (g - 1)
	}
	fd, err := openNetlink(groups, 0)
	if err != nil {
		return nil, nil, err
	}
	var mu sync.Mutex
	open, buf := true, make([]byte, maxReply)
	changed = func() bool {
		mu.Lock()
		defer mu.Unlock()
		return !open || drain(fd, buf)
	}
	closeFn = func() {
		mu.Lock()
		defer mu.Unlock()
		if open {
			open = false
			_ = unix.Close(fd)
		}
	}
	return changed, closeFn, nil
}

// drain reads up to maxDrain queued notifications without waiting.
func drain(fd int, buf []byte) bool {
	seen := false
	for range maxDrain {
		_, _, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
		switch {
		case err == nil:
			seen = true
		case errors.Is(err, unix.EAGAIN):
			return seen
		case errors.Is(err, unix.EINTR):
		default:
			return true
		}
	}
	return true
}

// openNetlink opens a NETLINK_ROUTE socket bound to groups. A wait above zero is its receive
// timeout; a wait of zero makes it non-blocking.
func openNetlink(groups uint32, wait time.Duration) (int, error) {
	typ := unix.SOCK_RAW | unix.SOCK_CLOEXEC
	if wait == 0 {
		typ |= unix.SOCK_NONBLOCK
	}
	fd, err := unix.Socket(unix.AF_NETLINK, typ, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, err
	}
	tv := unix.NsecToTimeval(wait.Nanoseconds())
	if wait > 0 {
		err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	}
	if err == nil {
		err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups})
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// receive reads one datagram from the kernel into buf. A datagram cut by the buffer, or one
// whose sender is not the kernel, is an error. A receive with a timeout is not restarted after a
// signal, so an interrupted one is tried again, up to maxIntr receives in all, each with the
// socket's whole timeout.
func receive(fd int, buf []byte) ([]byte, error) {
	for range maxIntr {
		n, _, flags, from, err := unix.Recvmsg(fd, buf, nil, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if sa, ok := from.(*unix.SockaddrNetlink); !ok || sa.Pid != 0 || flags&unix.MSG_TRUNC != 0 {
			return nil, errReply
		}
		return buf[:n], nil
	}
	return nil, unix.EINTR
}
