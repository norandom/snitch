// rtmsg.go: the rtnetlink messages of the route side, built and parsed (task 5.2). The parsers
// take the kernel's replies as untrusted bytes: every length is checked against what is left,
// attribute walks end with the buffer, and a reply that does not answer the request (another
// sequence number or message type, a route of another family, a second message after a route) is
// an error.
//
// Fail-safe implications: none on kernel egress. A reply that does not parse is an error, which
// the route side answers as not inner; a link that does not parse, or is neither a layer-3 tun
// nor a kernel WireGuard device, is no tunnel interface.
package tunnel

import (
	"encoding/binary"
	"errors"

	"golang.org/x/sys/unix"
)

// errReply is a netlink reply that is not the answer to the request.
var errReply = errors.New("unexpected netlink reply")

// nlaTypeMask strips the nested and byte-order flags from an attribute's type (NLA_TYPE_MASK).
const nlaTypeMask = 0x3fff

func align(n int) int { return (n + 3) &^ 3 }

// request is one netlink message: a header of type typ, flags and seq, then body's parts.
func request(typ, flags uint16, seq uint32, body ...[]byte) []byte {
	b := make([]byte, unix.SizeofNlMsghdr)
	for _, p := range body {
		b = append(b, p...)
	}
	ne := binary.NativeEndian
	ne.PutUint32(b[0:], uint32(len(b)))
	ne.PutUint16(b[4:], typ)
	ne.PutUint16(b[6:], flags)
	ne.PutUint32(b[8:], seq)
	return b
}

// attr is one attribute, padded to the alignment.
func attr(t uint16, v []byte) []byte {
	b := make([]byte, align(unix.SizeofRtAttr+len(v)))
	binary.NativeEndian.PutUint16(b[0:], uint16(unix.SizeofRtAttr+len(v)))
	binary.NativeEndian.PutUint16(b[2:], t)
	copy(b[unix.SizeofRtAttr:], v)
	return b
}

// routeRequest asks for the route to one address (RTM_GETROUTE) with nothing but the
// destination: no mark, source, input or output interface.
func routeRequest(addr []byte, family uint8, seq uint32) []byte {
	rt := make([]byte, unix.SizeofRtMsg)
	rt[0], rt[1] = family, uint8(len(addr)*8)
	return request(unix.RTM_GETROUTE, unix.NLM_F_REQUEST, seq, rt, attr(unix.RTA_DST, addr))
}

// linkRequest asks for a dump of the links of one kind (RTM_GETLINK with IFLA_INFO_KIND). A kernel
// that does not know the kind (its module not loaded) can answer with links of other kinds, which
// the parser drops.
func linkRequest(kind string, seq uint32) []byte {
	info := attr(unix.IFLA_INFO_KIND, append([]byte(kind), 0))
	return request(unix.RTM_GETLINK, unix.NLM_F_REQUEST|unix.NLM_F_DUMP, seq,
		make([]byte, unix.SizeofIfInfomsg), attr(unix.IFLA_LINKINFO|unix.NLA_F_NESTED, info))
}

// message parses the first message of b, which must answer seq: its type, its body and what
// follows it. An error message carries the kernel's errno.
func message(b []byte, seq uint32) (typ uint16, body, rest []byte, err error) {
	if len(b) < unix.SizeofNlMsghdr {
		return 0, nil, nil, errReply
	}
	ne := binary.NativeEndian
	n := int(ne.Uint32(b[0:]))
	if n < unix.SizeofNlMsghdr || n > len(b) || ne.Uint32(b[8:]) != seq {
		return 0, nil, nil, errReply
	}
	typ, body, rest = ne.Uint16(b[4:]), b[unix.SizeofNlMsghdr:n], b[min(align(n), len(b)):]
	if typ != unix.NLMSG_ERROR {
		return typ, body, rest, nil
	}
	if len(body) < 4 || int32(ne.Uint32(body)) >= 0 {
		return 0, nil, nil, errReply
	}
	return 0, nil, nil, unix.Errno(-int32(ne.Uint32(body)))
}

// attrs calls fn for each attribute of b; a length that does not fit is an error.
func attrs(b []byte, fn func(t uint16, v []byte) error) error {
	for len(b) > 0 {
		if len(b) < unix.SizeofRtAttr {
			return errReply
		}
		n := int(binary.NativeEndian.Uint16(b[0:]))
		if n < unix.SizeofRtAttr || n > len(b) {
			return errReply
		}
		if err := fn(binary.NativeEndian.Uint16(b[2:])&nlaTypeMask, b[unix.SizeofRtAttr:n]); err != nil {
			return err
		}
		b = b[min(align(n), len(b)):]
	}
	return nil
}

// parseRoute reads the output interface from the reply to routeRequest: exactly one
// RTM_NEWROUTE of the family asked, with exactly one RTA_OIF, and nothing after it.
func parseRoute(b []byte, seq uint32, family uint8) (int32, error) {
	typ, body, rest, err := message(b, seq)
	if err != nil {
		return 0, err
	}
	if typ != unix.RTM_NEWROUTE || len(rest) != 0 || len(body) < unix.SizeofRtMsg || body[0] != family {
		return 0, errReply
	}
	return routeOif(body[unix.SizeofRtMsg:])
}

// routeOif is the one RTA_OIF of a route's attributes, 4 bytes and above zero.
func routeOif(b []byte) (int32, error) {
	var oif int32
	seen := 0
	err := attrs(b, func(t uint16, v []byte) error {
		if t != unix.RTA_OIF {
			return nil
		}
		if len(v) != 4 {
			return errReply
		}
		oif, seen = int32(binary.NativeEndian.Uint32(v)), seen+1
		return nil
	})
	if err != nil || seen != 1 || oif <= 0 {
		return 0, errReply
	}
	return oif, nil
}

// parseLinks reads one receive of a link dump: the tunnel links in it, whether the dump is done,
// and how many messages it held.
func parseLinks(b []byte, seq uint32) (out []Link, done bool, n int, err error) {
	for len(b) > 0 {
		typ, body, rest, err := message(b, seq)
		if err != nil {
			return nil, false, n, err
		}
		n++
		switch typ {
		case unix.NLMSG_DONE:
			if len(body) >= 4 && binary.NativeEndian.Uint32(body) != 0 {
				return nil, false, n, errReply
			}
			return out, true, n, nil
		case unix.RTM_NEWLINK:
			l, ok, err := parseLink(body)
			if err != nil {
				return nil, false, n, err
			}
			if ok {
				out = append(out, l)
			}
		default:
			return nil, false, n, errReply
		}
		b = rest
	}
	return out, false, n, nil
}

// parseLink reads one RTM_NEWLINK: a tunnel link, or ok false for any other link.
func parseLink(body []byte) (Link, bool, error) {
	if len(body) < unix.SizeofIfInfomsg {
		return Link{}, false, errReply
	}
	l := Link{Index: int32(binary.NativeEndian.Uint32(body[4:]))}
	var kind string
	var data []byte
	err := attrs(body[unix.SizeofIfInfomsg:], func(t uint16, v []byte) error {
		switch t {
		case unix.IFLA_IFNAME:
			l.Name = cString(v)
		case unix.IFLA_LINKINFO:
			return attrs(v, func(t uint16, v []byte) error {
				switch t {
				case unix.IFLA_INFO_KIND:
					kind = cString(v)
				case unix.IFLA_INFO_DATA:
					data = v
				}
				return nil
			})
		}
		return nil
	})
	if err != nil {
		return Link{}, false, err
	}
	l.Kind = tunnelKind(kind, data)
	return l, l.Kind != "" && l.Index > 0 && validIfName(l.Name), nil
}

// tunnelKind is KindWireGuard for a wireguard link, KindTun for a tun link whose IFLA_TUN_TYPE
// is IFF_TUN, and "" for anything else, a tap device and a tun link without its type included.
func tunnelKind(kind string, data []byte) string {
	switch kind {
	case KindWireGuard:
		return KindWireGuard
	case KindTun:
		layer3 := false
		if attrs(data, func(t uint16, v []byte) error {
			if t == unix.IFLA_TUN_TYPE {
				layer3 = len(v) == 1 && v[0] == unix.IFF_TUN
			}
			return nil
		}) != nil || !layer3 {
			return ""
		}
		return KindTun
	}
	return ""
}

// cString is a NUL-terminated attribute without its NUL, or "" when it is not one.
func cString(v []byte) string {
	if len(v) == 0 || v[len(v)-1] != 0 {
		return ""
	}
	for _, c := range v[:len(v)-1] {
		if c == 0 {
			return ""
		}
	}
	return string(v[:len(v)-1])
}
