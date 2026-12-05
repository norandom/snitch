package tunnel

import (
	"net/netip"
	"strings"
	"testing"
)

// FuzzParseList: any text parses without a panic into at most maxListEntries valid entries
// and at most maxListProblems+1 problems, none of which quotes the text.
func FuzzParseList(f *testing.F) {
	for _, s := range []string{"", "openvpn tcp\n/opt/vpn/client\n# c\n", "a b c\n", "\xff\n", "/x/../y\n", "x\x1b\n", "\r\n\r\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		l := ParseList(b)
		if len(l.entries) > maxListEntries || len(l.Problems) > maxListProblems+1 {
			t.Fatalf("%d entries, %d problems", len(l.entries), len(l.Problems))
		}
		for e := range l.entries {
			if !validName(e) && !validPath(e) {
				t.Fatalf("invalid entry %q", e)
			}
		}
		for _, p := range l.Problems {
			if !safe(p) || strings.Contains(p, "\n") {
				t.Fatalf("problem %q is not one safe line", p)
			}
		}
	})
}

// FuzzInterfaceOf: any fdinfo text yields no name or a valid one.
func FuzzInterfaceOf(f *testing.F) {
	for _, s := range []string{tunInfo("58", "02104002", "tailscale0"), tunInfo("0", "02100002", ""), "iff:\tx\niff:\ty\n", "iff:\t\xff"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if name, ok := interfaceOf(b); (ok && !validIfName(name)) || (!ok && name != "") {
			t.Fatalf("interfaceOf(%q) = %q %v", b, name, ok)
		}
	})
}

// FuzzScanDoubtIsOrdinary: a process seen with any path, interface name and list is transport
// only on evidence that holds: a valid path, a valid interface or a list entry naming it, UDP
// (or TCP the list allows) to a peer address on a port other than 53 and 3478.
func FuzzScanDoubtIsOrdinary(f *testing.F) {
	f.Add("/usr/sbin/tailscaled", "tailscale0", []byte(""), uint8(17), uint16(41641), "203.0.113.7")
	f.Add("/usr/sbin/openvpn", "", []byte("openvpn tcp\n"), uint8(6), uint16(443), "192.0.2.10")
	f.Add("/tmp/x\x1b", "tun0", []byte(""), uint8(17), uint16(1), "8.8.8.8")
	f.Fuzz(func(t *testing.T, path, iff string, list []byte, proto uint8, port uint16, addr string) {
		a, err := netip.ParseAddr(addr)
		if err != nil {
			return
		}
		key := Exe{Ino: 1, Dev: 1}
		s := Scan(Sources{Table: func() ([]Process, error) { return []Process{{Pid: 7, Path: path, Tun: []string{iff}}}, nil },
			Identity: func(Process) (Exe, error) { return key, nil }, Resolve: func(string) (Resolved, error) { return Resolved{Exe: key, Sealed: true}, nil }},
			ParseList(list))
		if s.Classify(Flow{Exe: key, Pid: 7, Addr: a, Proto: proto, Port: port}) != Transport {
			return
		}
		if !evidenceHolds(path, iff, ParseList(list), proto, port, a) {
			t.Fatalf("transport without evidence: path %q iff %q list %q proto %d port %d addr %s", path, iff, list, proto, port, a)
		}
	})
}

// evidenceHolds restates the rule for Transport in one expression over the package's own
// predicates (validPath, validIfName, List.match, peer): it checks how Scan and Classify combine
// them, not the predicates themselves, which have tests of their own.
func evidenceHolds(path, iff string, list List, proto uint8, port uint16, a netip.Addr) bool {
	tcp, listed := list.match(path)
	carrier := validPath(path) && (validIfName(iff) || listed)
	encapsulates := proto == 17 || (proto == 6 && tcp)
	return carrier && encapsulates && port != 53 && port != 3478 && peer(a)
}
