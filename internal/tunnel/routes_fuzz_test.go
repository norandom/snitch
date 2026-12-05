package tunnel

import (
	"testing"

	"golang.org/x/sys/unix"
)

// FuzzParseRoute: any bytes give an error or an interface index above zero, without a panic.
func FuzzParseRoute(f *testing.F) {
	v4 := uint8(unix.AF_INET)
	f.Add(routeReply(7, v4, attr(unix.RTA_TABLE, u32(52)), attr(unix.RTA_OIF, u32(4))))
	f.Add(routeReply(7, v4, attr(unix.RTA_OIF, u32(4)), attr(unix.RTA_OIF, u32(2))))
	f.Add(errorReply(7, unix.ENETUNREACH))
	f.Add(routeReply(7, v4, []byte{200, 0, unix.RTA_OIF, 0}))
	f.Fuzz(func(t *testing.T, b []byte) {
		oif, err := parseRoute(b, 7, v4)
		if (err == nil) != (oif > 0) {
			t.Fatalf("parseRoute = %d, %v", oif, err)
		}
	})
}

// FuzzParseLinks: any bytes give only valid tunnel links (an index above zero, a valid name, one
// of the two kinds), without a panic.
func FuzzParseLinks(f *testing.F) {
	f.Add(append(linkMsg(3, 4, "tailscale0", "tun", unix.IFF_TUN), linkMsg(3, 9, "wg0", "wireguard", 0)...))
	f.Add(append(linkMsg(3, 5, "tap0", "tun", unix.IFF_TAP), request(unix.NLMSG_DONE, 0, 3, u32(0))...))
	f.Add(errorReply(3, unix.EPERM))
	f.Fuzz(func(t *testing.T, b []byte) {
		links, _, n, err := parseLinks(b, 3)
		if (err != nil && links != nil) || n < 0 {
			t.Fatalf("parseLinks = %+v, %d, %v", links, n, err)
		}
		for _, l := range links {
			if l.Index <= 0 || !validIfName(l.Name) || (l.Kind != KindTun && l.Kind != KindWireGuard) {
				t.Fatalf("parseLinks returned %+v", l)
			}
		}
	})
}
