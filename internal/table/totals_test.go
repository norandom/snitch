package table

import (
	"reflect"
	"slices"
	"testing"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/clean"
)

// tunnelled is the fixture of the counting tests: firefox reaches a host inside the tunnel
// (inner, 1000 bytes) and tailscaled carries those bytes, encrypted, to its peer (transport,
// 1100 bytes with the encapsulation); tailscaled also sends to two more peers and its control
// plane over TCP (ordinary), and curl sends outside the tunnel.
func tunnelled() Store {
	return (Store{}).Replace([]api.Entry{
		{Program: "firefox", Addr: "100.64.0.5", Port: 443, Protocol: "tcp", BytesSent: 1000, Rate: 10, Tunnel: api.TunnelInner, TunnelVia: "tailscale0"},
		{Program: "tailscaled", Addr: "203.0.113.7", Port: 41641, Protocol: "udp", BytesSent: 1100, Rate: 11, Tunnel: api.TunnelTransport},
		{Program: "tailscaled", Addr: "203.0.113.8", Port: 41641, Protocol: "udp", BytesSent: 40, Rate: 1, Tunnel: api.TunnelTransport},
		{Program: "tailscaled", Addr: "203.0.113.9", Port: 41641, Protocol: "udp", BytesSent: 0, Tunnel: api.TunnelTransport},
		{Program: "tailscaled", Addr: "198.51.100.9", Port: 443, Protocol: "tcp", BytesSent: 300, Rate: 3},
		{Program: "curl", Addr: "1.1.1.1", Port: 443, Protocol: "tcp", BytesSent: 500, Rate: 5},
	})
}

// totalOf is the egress graph's heading over a store: the bytes of every source and the
// programs that sent them.
func totalOf(s Store) (uint64, float64, int) {
	var bytes uint64
	var rate float64
	for _, f := range Flows(s, s.Len(), 0) {
		bytes += f.Total
		rate += f.Rate
	}
	return bytes, rate, Programs(s)
}

func TestCountedCountsTunnelledBytesOnce(t *testing.T) {
	s := (Store{}).Replace([]api.Entry{
		{Program: "firefox", Addr: "100.64.0.5", Port: 443, Protocol: "tcp", BytesSent: 1000, Tunnel: api.TunnelInner, TunnelVia: "tailscale0"},
		{Program: "tailscaled", Addr: "203.0.113.7", Port: 41641, Protocol: "udp", BytesSent: 1100, Tunnel: api.TunnelTransport},
	})
	if got, _, progs := totalOf(Counted(s, false)); got != 1000 || progs != 1 {
		t.Fatalf("transport left out: %d bytes by %d programs, want the application's 1000 by 1", got, progs)
	}
	if got, _, progs := totalOf(Counted(s, true)); got != 2100 || progs != 2 {
		t.Fatalf("transport included: %d bytes by %d programs, want the sum 2100 by 2", got, progs)
	}
	if c := TransportIn(s); !reflect.DeepEqual(c, Carried{Rows: 1, Bytes: 1100, Senders: []clean.Safe{"tailscaled"}}) {
		t.Fatalf("TransportIn = %+v, want 1 row, 1100 bytes, tailscaled", c)
	}
}

func TestCountedTotalsRatesAndProgramsInBothStates(t *testing.T) {
	s := tunnelled()
	out, outRate, outProgs := totalOf(Counted(s, false))
	in, inRate, inProgs := totalOf(Counted(s, true))
	if out != 1800 || outRate != 18 || outProgs != 3 {
		t.Fatalf("left out: %d bytes %v/s by %d programs, want 1800 18/s by 3", out, outRate, outProgs)
	}
	if in != 2940 || inRate != 30 || inProgs != 3 {
		t.Fatalf("included: %d bytes %v/s by %d programs, want 2940 30/s by 3", in, inRate, inProgs)
	}
	if c := TransportIn(s); c.Rows != 3 || len(c.Senders) != 1 || out+c.Bytes != in {
		t.Fatalf("TransportIn = %+v: 3 rows of one program, left out %d + transport must equal included %d", c, out, in)
	}
}

func TestCountedWithoutTransportChangesNothing(t *testing.T) {
	if got := Counted(Store{}, false); got.Len() != 0 {
		t.Fatalf("empty store counted %d rows", got.Len())
	}
	plain := (Store{}).Replace([]api.Entry{{Program: "curl", Addr: "1.1.1.1", Port: 443, Protocol: "tcp", BytesSent: 5}})
	if got := Counted(plain, false); got.Len() != 1 || !reflect.DeepEqual(TransportIn(plain), Carried{}) {
		t.Fatalf("a store without transport changed: %d rows, %+v", got.Len(), TransportIn(plain))
	}
}

func TestTransportInNamesSendersByBytes(t *testing.T) {
	s := (Store{}).Replace([]api.Entry{
		{Program: "unknown", Path: "/usr/sbin/openvpn", Addr: "203.0.113.1", Port: 1194, Protocol: "udp", BytesSent: 10, Tunnel: api.TunnelTransport},
		{Program: "tailscaled", Addr: "203.0.113.2", Port: 41641, Protocol: "udp", BytesSent: 900, Tunnel: api.TunnelTransport},
		{Program: "unknown", Path: "/opt/vpn", Addr: "203.0.113.3", Port: 51820, Protocol: "udp", BytesSent: 0, Tunnel: api.TunnelTransport},
		{Program: "unknown", Comm: "wg-b", Addr: "203.0.113.4", Port: 51820, Protocol: "udp", BytesSent: 6, Tunnel: api.TunnelTransport},
		{Program: "unknown", Comm: "wg-a", Addr: "203.0.113.5", Port: 51820, Protocol: "udp", BytesSent: 6, Tunnel: api.TunnelTransport},
	})
	want := Carried{Rows: 5, Bytes: 922, Senders: []clean.Safe{"tailscaled", "unidentified (wg-a)", "/usr/sbin/openvpn"}}
	if got := TransportIn(s); !reflect.DeepEqual(got, want) {
		t.Fatalf("TransportIn = %+v, want %+v (no name for a program whose transport sent nothing)", got, want)
	}
}

// senders are the source labels of flows, in order, a transport source marked with "*".
func senders(flows []Flow) []string {
	out := make([]string, len(flows))
	for i, f := range flows {
		out[i] = string(f.Sender) + map[bool]string{true: " *"}[f.Transport]
	}
	return out
}

func TestCountedSourcesOrderAndTopTen(t *testing.T) {
	s := tunnelled()
	if got, want := senders(Flows(Counted(s, false), 10, 1)), []string{"firefox", "curl", "tailscaled"}; !slices.Equal(got, want) {
		t.Fatalf("left out: sources %v, want %v", got, want)
	}
	if got, want := senders(Flows(Counted(s, true), 10, 1)), []string{"tailscaled *", "firefox", "curl", "tailscaled"}; !slices.Equal(got, want) {
		t.Fatalf("included: sources %v, want %v", got, want)
	}
	if got := senders(Flows(Counted(s, false), 1, 0)); !slices.Equal(got, []string{"firefox"}) {
		t.Fatalf("left out: the top source is %v, want firefox", got)
	}
	if got := senders(Flows(Counted(s, true), 1, 0)); !slices.Equal(got, []string{"tailscaled *"}) {
		t.Fatalf("included: the top source is %v, want tailscaled's transport", got)
	}
}

func TestCountedTransportIsASourceOfItsOwn(t *testing.T) {
	s := tunnelled()
	own := Flows(Counted(s, false), 10, 1)[2]
	if own.Sender != "tailscaled" || own.Total != 300 || own.More != 0 || own.Transport {
		t.Fatalf("tailscaled's own source = %+v, want 300 bytes and no peer in its + N more", own)
	}
	tr := Flows(Counted(s, true), 10, 1)[0]
	want := Flow{Sender: "tailscaled", Total: 1140, Rate: 12, Dests: []Dest{{Name: "203.0.113.7", Bytes: 1100}}, More: 1, MoreBytes: 40, Transport: true}
	if !reflect.DeepEqual(tr, want) {
		t.Fatalf("transport source = %+v, want %+v", tr, want)
	}
	if got := Sender(api.Entry{Program: "tailscaled", Tunnel: api.TunnelTransport}); got != "tailscaled" {
		t.Fatalf("a transport row's label = %q, want the plain name", got)
	}
}

func TestCountedEqualSourcesKeepOneOrder(t *testing.T) {
	s := (Store{}).Replace([]api.Entry{
		{Program: "tailscaled", Addr: "203.0.113.7", Port: 41641, Protocol: "udp", BytesSent: 500, Tunnel: api.TunnelTransport},
		{Program: "tailscaled", Addr: "198.51.100.9", Port: 443, Protocol: "tcp", BytesSent: 500},
	})
	for range 20 {
		if got := senders(Flows(Counted(s, true), 10, 1)); !slices.Equal(got, []string{"tailscaled", "tailscaled *"}) {
			t.Fatalf("equal sources = %v, want the program's own before its transport", got)
		}
	}
}
