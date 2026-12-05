package tunnel

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func u32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

// routeReply is a kernel reply to routeRequest: RTM_NEWROUTE of family with the given attributes.
func routeReply(seq uint32, family uint8, attrs ...[]byte) []byte {
	rt := make([]byte, unix.SizeofRtMsg)
	rt[0] = family
	return request(unix.RTM_NEWROUTE, 0, seq, append([][]byte{rt}, attrs...)...)
}

// negErrno is the kernel's encoding of an errno in a reply: its negative.
func negErrno(e unix.Errno) []byte { return u32(uint32(-int32(e))) }

func errorReply(seq uint32, e unix.Errno) []byte {
	return request(unix.NLMSG_ERROR, 0, seq, negErrno(e), make([]byte, unix.SizeofNlMsghdr))
}

func TestParseRoute(t *testing.T) {
	v4, v6 := uint8(unix.AF_INET), uint8(unix.AF_INET6)
	ok := routeReply(7, v4, attr(unix.RTA_TABLE, u32(52)), attr(unix.RTA_DST, []byte{1, 1, 1, 1}), attr(unix.RTA_OIF, u32(4)))
	if oif, err := parseRoute(ok, 7, v4); oif != 4 || err != nil {
		t.Fatalf("parseRoute = %d, %v; want 4", oif, err)
	}
	if _, err := parseRoute(errorReply(7, unix.ENETUNREACH), 7, v4); !errors.Is(err, unix.ENETUNREACH) {
		t.Errorf("an error reply gave %v, want ENETUNREACH", err)
	}
	bad := map[string][]byte{
		"empty":                     nil,
		"short header":              ok[:10],
		"length past the end":       ok[:len(ok)-4],
		"another sequence":          routeReply(8, v4, attr(unix.RTA_OIF, u32(4))),
		"another family":            routeReply(7, v6, attr(unix.RTA_OIF, u32(4))),
		"no output interface":       routeReply(7, v4, attr(unix.RTA_TABLE, u32(52))),
		"two output interfaces":     routeReply(7, v4, attr(unix.RTA_OIF, u32(4)), attr(unix.RTA_OIF, u32(2))),
		"a short output interface":  routeReply(7, v4, attr(unix.RTA_OIF, []byte{4, 0})),
		"a long output interface":   routeReply(7, v4, attr(unix.RTA_OIF, []byte{4, 0, 0, 0, 0, 0, 0, 0})),
		"output interface 0":        routeReply(7, v4, attr(unix.RTA_OIF, u32(0))),
		"a second message":          append(routeReply(7, v4, attr(unix.RTA_OIF, u32(4))), routeReply(7, v4, attr(unix.RTA_OIF, u32(2)))...),
		"another type":              request(unix.RTM_NEWLINK, 0, 7, make([]byte, unix.SizeofRtMsg), attr(unix.RTA_OIF, u32(4))),
		"a short rtmsg":             request(unix.RTM_NEWROUTE, 0, 7, []byte{v4}),
		"an attribute past the end": routeReply(7, v4, []byte{200, 0, unix.RTA_OIF, 0, 4, 0, 0, 0}),
		"an attribute of length 2":  routeReply(7, v4, []byte{2, 0, unix.RTA_OIF, 0}),
		"an ack":                    request(unix.NLMSG_ERROR, 0, 7, u32(0), make([]byte, unix.SizeofNlMsghdr)),
	}
	for what, b := range bad {
		if oif, err := parseRoute(b, 7, v4); err == nil || oif != 0 {
			t.Errorf("%s: parseRoute = %d, %v; want an error", what, oif, err)
		}
	}
}

// linkMsg is one RTM_NEWLINK of index, name and kind, with the tun type when typ is not zero.
func linkMsg(seq uint32, index uint32, name, kind string, typ byte) []byte {
	ifi := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint32(ifi[4:], index)
	info := attr(unix.IFLA_INFO_KIND, append([]byte(kind), 0))
	if typ != 0 {
		info = append(info, attr(unix.IFLA_INFO_DATA|unix.NLA_F_NESTED, attr(unix.IFLA_TUN_TYPE, []byte{typ}))...)
	}
	return request(unix.RTM_NEWLINK, unix.NLM_F_MULTI, seq, ifi, attr(unix.IFLA_IFNAME, append([]byte(name), 0)),
		attr(unix.IFLA_LINKINFO|unix.NLA_F_NESTED, info))
}

func TestParseLinks(t *testing.T) {
	b := append(linkMsg(3, 4, "tailscale0", "tun", unix.IFF_TUN), linkMsg(3, 5, "tap0", "tun", unix.IFF_TAP)...)
	b = append(b, linkMsg(3, 6, "tun1", "tun", 0)...)
	b = append(b, linkMsg(3, 9, "wg0", "wireguard", 0)...)
	b = append(b, linkMsg(3, 10, "veth0", "veth", 0)...)
	b = append(b, linkMsg(3, 11, "bad/name", "wireguard", 0)...)
	b = append(b, linkMsg(3, 12, "tun\x002", "tun", unix.IFF_TUN)...)
	got, done, n, err := parseLinks(b, 3)
	want := []Link{{4, "tailscale0", KindTun}, {9, "wg0", KindWireGuard}}
	if err != nil || done || n != 7 || !slices.Equal(got, want) {
		t.Fatalf("parseLinks = %+v, %v, %d, %v; want %+v, not done, 7 messages", got, done, n, err, want)
	}
	got, done, n, err = parseLinks(append(linkMsg(3, 4, "tun0", "tun", unix.IFF_TUN), request(unix.NLMSG_DONE, 0, 3, u32(0))...), 3)
	if err != nil || !done || n != 2 || len(got) != 1 {
		t.Errorf("a part ending the dump: %+v, %v, %d, %v", got, done, n, err)
	}
}

func TestParseLinksRefuses(t *testing.T) {
	for what, b := range map[string][]byte{
		"another sequence":   linkMsg(4, 4, "tun0", "tun", unix.IFF_TUN),
		"a failed dump":      request(unix.NLMSG_DONE, 0, 3, negErrno(unix.EINTR)),
		"an error":           errorReply(3, unix.EPERM),
		"another type":       request(unix.RTM_NEWROUTE, 0, 3, make([]byte, unix.SizeofIfInfomsg)),
		"a short ifinfomsg":  request(unix.RTM_NEWLINK, 0, 3, make([]byte, 8)),
		"a broken attribute": request(unix.RTM_NEWLINK, 0, 3, make([]byte, unix.SizeofIfInfomsg), []byte{9, 0, 3, 0}),
		"a broken link info": request(unix.RTM_NEWLINK, 0, 3, make([]byte, unix.SizeofIfInfomsg), attr(unix.IFLA_LINKINFO, []byte{9, 0, 1, 0})),
	} {
		if got, _, _, err := parseLinks(b, 3); err == nil || got != nil {
			t.Errorf("%s: parseLinks = %+v, %v; want an error", what, got, err)
		}
	}
}

func TestCString(t *testing.T) {
	for in, want := range map[string]string{"tun0\x00": "tun0", "tun0": "", "": "", "\x00": "", "t\x00n\x00": ""} {
		if got := cString([]byte(in)); got != want {
			t.Errorf("cString(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestRealLookupOfLoopback asks this host's kernel, unprivileged: loopback leaves through lo,
// as IPv4, IPv6 and v4-mapped.
func TestRealLookupOfLoopback(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skipf("no lo: %v", err)
	}
	for _, a := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1"} {
		if oif, err := LookupRoute(netip.MustParseAddr(a)); err != nil || oif != int32(lo.Index) {
			t.Errorf("LookupRoute(%s) = %d, %v; want lo (%d)", a, oif, err, lo.Index)
		}
	}
	if _, err := LookupRoute(netip.Addr{}); err == nil {
		t.Error("an invalid address was looked up")
	}
}

// TestRealLinksAndWatcher reads this host's tunnel interfaces and opens the watcher, unprivileged.
// What they find depends on the host; that every link is valid and a closed watcher reports a
// change does not.
func TestRealLinksAndWatcher(t *testing.T) {
	links, err := ReadLinks()
	if err != nil {
		t.Fatalf("ReadLinks: %v", err)
	}
	for _, l := range links {
		if l.Index <= 0 || !validIfName(l.Name) || (l.Kind != KindTun && l.Kind != KindWireGuard) {
			t.Errorf("ReadLinks returned %+v", l)
		}
	}
	changed, closeFn, err := RouteChanges()
	if err != nil {
		t.Fatalf("RouteChanges: %v", err)
	}
	changed()
	closeFn()
	closeFn()
	if !changed() {
		t.Error("a closed watcher reports no change")
	}
}
