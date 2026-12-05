package tunnel

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/contract"
	"github.com/norandom/snitch/internal/contract/contracttest"
)

const (
	tcp = 6
	udp = 17
)

func flow(f fixture, addr string, proto uint8, port uint16) Flow {
	return Flow{Exe: f.exeKey, Pid: f.pid, Addr: netip.MustParseAddr(addr), Proto: proto, Port: port}
}

type classCase struct {
	what string
	f    Flow
	want Class
}

// fixtureCases are the flows of the fixtures without a list: the three tunnel daemons'
// transport, their DNS and control plane, and the non-carriers.
func fixtureCases() []classCase {
	otherPid := flow(tailscaled, "203.0.113.7", udp, 41641)
	otherPid.Pid = 1
	return []classCase{
		{"tailscaled WireGuard to a peer", flow(tailscaled, "203.0.113.7", udp, 41641), Transport},
		{"tailscaled to a peer, v4-mapped", flow(tailscaled, "::ffff:203.0.113.7", udp, 41641), Transport},
		{"tailscaled to a v6 peer", flow(tailscaled, "2001:db8::7", udp, 41641), Transport},
		{"tailscaled STUN on the same socket", flow(tailscaled, "198.51.100.3", udp, 3478), Ordinary},
		{"tailscaled DNS", flow(tailscaled, "8.8.8.8", udp, 53), Ordinary},
		{"tailscaled control plane over TCP", flow(tailscaled, "192.200.0.104", tcp, 443), Ordinary},
		{"tailscaled DERP over TCP", flow(tailscaled, "199.38.181.104", tcp, 443), Ordinary},
		{"tailscaled to a LAN peer", flow(tailscaled, "192.168.1.20", udp, 41641), Ordinary},
		{"tailscaled to a tailnet v6 address", flow(tailscaled, "fd7a:115c:a1e0::1", udp, 41641), Ordinary},
		{"tailscaled SSDP multicast", flow(tailscaled, "239.255.255.250", udp, 1900), Ordinary},
		{"tailscaled broadcast", flow(tailscaled, "255.255.255.255", udp, 41641), Ordinary},
		{"tailscaled ICMP", flow(tailscaled, "203.0.113.7", 1, 0), Ordinary},
		{"another process of tailscaled holding no tun", otherPid, Ordinary},
		{"openvpn to its peer", flow(openvpn, "192.0.2.10", udp, 1194), Transport},
		{"openvpn DNS", flow(openvpn, "192.0.2.53", udp, 53), Ordinary},
		{"openvpn TCP without the list", flow(openvpn, "192.0.2.10", tcp, 443), Ordinary},
		{"wireguard-go to its peer", flow(wireguardGo, "198.51.100.20", udp, 51820), Transport},
		{"wireguard-go DNS", flow(wireguardGo, "1.1.1.1", udp, 53), Ordinary},
		{"boringtun to its peer", flow(boringtun, "198.51.100.21", udp, 51820), Transport},
		{"curl QUIC", flow(curl, "203.0.113.7", udp, 443), Ordinary},
		{"curl TCP", flow(curl, "203.0.113.7", tcp, 443), Ordinary},
		{"python3 holding an unattached tun", flow(unattached, "203.0.113.7", udp, 41641), Ordinary},
		{"a program no scan saw", Flow{Exe: Exe{Ino: 77}, Pid: 77, Addr: netip.MustParseAddr("203.0.113.7"), Proto: udp, Port: 9}, Ordinary},
	}
}

func checkCases(t *testing.T, s *State, cases []classCase) {
	t.Helper()
	for _, c := range cases {
		if got := s.Classify(c.f); got != c.want {
			t.Errorf("%s: Classify(%+v) = %q, want %q", c.what, c.f, got, c.want)
		}
	}
}

func TestScanClassifiesTheFixtures(t *testing.T) {
	s := scanFixtures(t, ParseList(nil))
	checkCases(t, s, fixtureCases())
	for _, h := range hostile {
		if got := s.Classify(flow(h, "203.0.113.7", udp, 41641)); got != Ordinary {
			t.Errorf("hostile %s: %q, want ordinary", h.exe, got)
		}
	}
}

func TestListAddsCarriersAndTCP(t *testing.T) {
	s := scanFixtures(t, ParseList([]byte("openvpn tcp\n/usr/bin/curl\n")))
	cases := []classCase{
		{"openvpn over TCP, listed tcp", flow(openvpn, "192.0.2.10", tcp, 443), Transport},
		{"openvpn TCP to port 53, listed tcp", flow(openvpn, "192.0.2.10", tcp, 53), Ordinary},
		{"openvpn DNS, listed tcp", flow(openvpn, "192.0.2.53", udp, 53), Ordinary},
		{"curl listed by path, UDP", flow(curl, "203.0.113.7", udp, 443), Transport},
		{"curl listed without tcp, TCP", flow(curl, "203.0.113.7", tcp, 443), Ordinary},
		{"curl listed, another pid of it", Flow{Exe: curl.exeKey, Pid: 1, Addr: netip.MustParseAddr("203.0.113.7"), Proto: udp, Port: 443}, Transport},
		{"tailscaled not listed tcp, TCP", flow(tailscaled, "192.200.0.104", tcp, 443), Ordinary},
	}
	checkCases(t, s, cases)
}

func TestFactsOfTheFixtures(t *testing.T) {
	s := scanFixtures(t, ParseList([]byte("/usr/bin/curl\nbad/name x\n")))
	f := s.Facts()
	wantCarriers := []string{"/usr/bin/curl", "/usr/bin/wireguard-go", "/usr/local/bin/boringtun-cli", "/usr/sbin/openvpn", "/usr/sbin/tailscaled"}
	if !slices.Equal(f.Carriers, wantCarriers) {
		t.Fatalf("carriers %q, want %q", f.Carriers, wantCarriers)
	}
	if want := []string{"tailscale0", "tun0", "wg0", "wg1"}; !slices.Equal(f.Interfaces, want) {
		t.Errorf("interfaces %q, want %q", f.Interfaces, want)
	}
	if len(f.Problems) != 1 || f.Problems[0] != "line 2 ignored: expected a name or an absolute path, optionally followed by tcp" {
		t.Errorf("problems %q", f.Problems)
	}
	f.Carriers[0] = "changed"
	if s.Facts().Carriers[0] != "/usr/bin/curl" {
		t.Error("Facts returned the state's own slice")
	}
}

// TestDoubtIsOrdinary is the fail-safe property: whatever goes wrong, no flow is transport.
func TestDoubtIsOrdinary(t *testing.T) {
	var none *State
	if none.Classify(flow(tailscaled, "203.0.113.7", udp, 41641)) != Ordinary || len(none.Facts().Carriers) != 0 {
		t.Error("a nil state knows a carrier")
	}
	failing := Sources{Table: func() ([]Process, error) { p, _ := fixtureTable(); return p, errors.New("permission denied") },
		Identity: func(Process) (Exe, error) { return tailscaled.exeKey, nil }, Resolve: func(string) (Resolved, error) { return Resolved{Exe: tailscaled.exeKey, Sealed: true}, nil }}
	s := Scan(failing, ParseList([]byte("tailscaled\n")))
	checkAllOrdinary(t, "unreadable table", s)
	if p := s.Facts().Problems; len(p) != 1 || p[0] != "process table not read: permission denied" {
		t.Errorf("problems %q", p)
	}
	noIdentity := Sources{Table: fixtureTable, Identity: func(Process) (Exe, error) { return Exe{}, errChanged }, Resolve: func(string) (Resolved, error) { return Resolved{Exe: tailscaled.exeKey, Sealed: true}, nil }}
	checkAllOrdinary(t, "no identity", Scan(noIdentity, ParseList(nil)))
	malformed := Sources{Identity: func(Process) (Exe, error) { return tailscaled.exeKey, nil }, Resolve: func(string) (Resolved, error) { return Resolved{Exe: tailscaled.exeKey, Sealed: true}, nil },
		Table: func() ([]Process, error) {
			return []Process{{Pid: 0, Path: "/usr/sbin/tailscaled", Tun: []string{"tailscale0"}},
				{Pid: tailscaled.pid, Path: "usr/sbin/tailscaled", Tun: []string{"tailscale0"}},
				{Pid: tailscaled.pid, Path: "/usr/sbin/tail\x1bscaled", Tun: []string{"tailscale0"}},
				{Pid: tailscaled.pid, Path: "/usr/sbin/../sbin/tailscaled", Tun: []string{"tailscale0"}},
				{Pid: tailscaled.pid, Path: "/usr/sbin/tailscaled", Tun: []string{"", "tail/scale", "tailscale0\n", "a:b", ".."}}}, nil
		}}
	checkAllOrdinary(t, "malformed processes", Scan(malformed, ParseList(nil)))
}

// fixtureTable is the fixtures as a table seam, without a fake root.
func fixtureTable() ([]Process, error) {
	return []Process{{Pid: tailscaled.pid, Path: tailscaled.exe, Tun: []string{"tailscale0"}},
		{Pid: openvpn.pid, Path: openvpn.exe, Tun: []string{"tun0"}}}, nil
}

func checkAllOrdinary(t *testing.T, what string, s *State) {
	t.Helper()
	for _, c := range fixtureCases() {
		if got := s.Classify(c.f); got != Ordinary {
			t.Errorf("%s: %s is %q, want ordinary", what, c.what, got)
		}
	}
	if c := s.Facts().Carriers; len(c) != 0 {
		t.Errorf("%s: carriers %q, want none", what, c)
	}
}

func TestContracts(t *testing.T) {
	identity, resolve := ProcIdentity("/proc", fakeIdentity(nil)), fakeResolve(nil)
	contracttest.Panics(t, contract.Precondition, func() { Scan(Sources{Table: fixtureTable, Resolve: resolve}, List{}) })
	contracttest.Panics(t, contract.Precondition, func() { Scan(Sources{Identity: identity, Resolve: resolve}, List{}) })
	contracttest.Panics(t, contract.Precondition, func() { Scan(Sources{Table: fixtureTable, Identity: identity}, List{}) })
	contracttest.Panics(t, contract.Precondition, func() { ProcTable(ProcReader{Open: OpenHolder, Now: time.Now}) })
	contracttest.Panics(t, contract.Precondition, func() { ProcTable(ProcReader{Root: "/proc", Now: time.Now}) })
	contracttest.Panics(t, contract.Precondition, func() { ProcTable(ProcReader{Root: "/proc", Open: OpenHolder}) })
	contracttest.Panics(t, contract.Precondition, func() { ResolvePlain(nil) })
	contracttest.Panics(t, contract.Precondition, func() { ProcIdentity("/proc", nil) })
	contracttest.Panics(t, contract.Precondition, func() { ProcIdentity("", fakeIdentity(nil)) })
	contracttest.Panics(t, contract.Precondition, func() { LoadList("/etc/snitch/tunnels", nil) })
	contracttest.Panics(t, contract.Precondition, func() { LoadList("", OpenList) })
}
