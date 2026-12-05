package tui

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/table"
)

// assertNotIn fails when screen holds any of subs.
func assertNotIn(t *testing.T, screen string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if strings.Contains(screen, sub) {
			t.Fatalf("screen holds %q:\n%s", sub, screen)
		}
	}
}

func TestTunnelGraphLeavesTransportOutUntilVGolden(t *testing.T) {
	t0 := feedTime()
	m := tunnelModel(t, t0, true, tunnelFixture(t0))
	if m.transport {
		t.Fatal("transport counts at start, want it left out")
	}
	out := flattenScreen(Render(m, t0))
	assertContainsAll(t, out, "EGRESS  last 1h   49K sent by 3 programs", " tunnel transport left out: 44K from tailscaled   v: include")
	assertNotIn(t, out, "[T]", "[transport]", "203.0.113.7")
	assertGolden(t, "tunnel_graph_out", out)

	in, fx := pressKey(m, "v", t0.Add(time.Second))
	if !in.transport || len(fx) != 0 || in.flowsAt != t0.Add(time.Second) {
		t.Fatalf("v: transport=%v fx=%#v flowsAt=%v, want included and redrawn at once", in.transport, fx, in.flowsAt)
	}
	if in.flowsBytes != m.flowsBytes+m.carried.Bytes || in.flowsAll != m.flowsAll {
		t.Fatalf("included %d by %d, want left out %d + transport %d by %d", in.flowsBytes, in.flowsAll, m.flowsBytes, m.carried.Bytes, m.flowsAll)
	}
	got := flattenScreen(Render(in, t0.Add(time.Second)))
	assertContainsAll(t, got, "EGRESS  last 1h   93K sent by 3 programs", " tunnel transport included: 44K from tailscaled   v: leave out",
		" tailscaled [T]", "203.0.113.7", " tailscaled    ", "egress graph counts tunnel transport (v: leave out)")
	assertGolden(t, "tunnel_graph_in", got)
}

func TestTunnelSwitchBackAndInTheOverview(t *testing.T) {
	t0 := feedTime()
	m := tunnelModel(t, t0, true, tunnelFixture(t0))
	in, _ := pressKey(m, "v", t0.Add(time.Second))
	back, _ := pressKey(in, "v", t0.Add(2*time.Second))
	if back.transport || back.flowsBytes != m.flowsBytes || back.notice != "egress graph leaves tunnel transport out (v: include)" {
		t.Fatalf("v again: transport=%v bytes=%d notice=%q, want left out with %d", back.transport, back.flowsBytes, back.notice, m.flowsBytes)
	}
	ov := tunnelModel(t, t0, false, tunnelFixture(t0))
	on, _ := pressKey(ov, "v", t0.Add(time.Second))
	if !on.transport || on.notice != "egress graph counts tunnel transport (v: leave out)" {
		t.Fatalf("v in the overview: transport=%v notice=%q", on.transport, on.notice)
	}
	if !slices.EqualFunc(on.rows, ov.rows, func(a, b table.Row) bool { return a.Title == b.Title && a.Sent == b.Sent && a.Rate == b.Rate }) {
		t.Fatal("v changed the overview's rows: every row keeps its own bytes in both states")
	}
	g, _ := pressKey(on, "e", t0.Add(2*time.Second))
	assertContainsAll(t, flattenScreen(Render(g, t0.Add(2*time.Second))), "93K sent by 3 programs", "tailscaled [T]")
	wide, _ := Update(g, Resize{W: 120, H: 24}, t0.Add(3*time.Second))
	assertContainsAll(t, flattenScreen(Render(wide, t0.Add(3*time.Second))), " tailscaled [transport] ", " tailscaled             ")
}

func TestTunnelVInSearchAndAgainstAnOlderDaemon(t *testing.T) {
	t0 := feedTime()
	s, _ := pressKey(tunnelModel(t, t0, false, tunnelFixture(t0)), "/", t0.Add(time.Second))
	s, _ = Update(s, Key{Name: "v", Text: "v", At: t0.Add(2 * time.Second)}, t0.Add(2*time.Second))
	if s.transport || s.search == nil || *s.search != "v" {
		t.Fatalf("v in search: transport=%v search=%v, want the letter typed", s.transport, s.search)
	}
	plain := tunnelModel(t, t0, true, graphEntries(t0))
	scr := flattenScreen(Render(plain, t0))
	assertNotIn(t, scr, "tunnel", "transport", "[T]", "[via", "[inner]")
	on, _ := pressKey(plain, "v", t0.Add(time.Second))
	lines := strings.Split(flattenScreen(Render(on, t0.Add(time.Second))), "\n")
	if lines[3] != "" || on.notice != "egress graph counts tunnel transport; none in this window (v: leave out)" {
		t.Fatalf("v without transport: third line %q, notice %q; want blank and the notice saying none", lines[3], on.notice)
	}
}

func TestTunnelGraphLineBlankWhenCountingIsOffAndFreshBeforeTheFirstSum(t *testing.T) {
	t0 := feedTime()
	m := tunnelModel(t, t0, true, tunnelFixture(t0))
	m.status = &api.Status{Running: true, Mode: "monitor", Counting: false}
	if third := strings.Split(flattenScreen(Render(m, t0)), "\n")[3]; third != "" {
		t.Fatalf("byte counting off: third line %q, want blank", third)
	}
	fresh := tunnelModel(t, t0, true, tunnelFixture(t0))
	fresh.flowsAt, fresh.carried = time.Time{}, table.Carried{}
	assertContainsAll(t, flattenScreen(Render(fresh, t0)), "49K sent by 3 programs", "tunnel transport left out: 44K from tailscaled")
}

func TestTunnelGraphTellsTwoUndeclaredCarriersApart(t *testing.T) {
	t0 := feedTime()
	entries := []api.Entry{
		{Program: "unknown", Path: "/usr/sbin/tailscaled", Addr: "203.0.113.7", Port: 41641, Protocol: "udp", BytesSent: 9000, LastSeen: t0.Format(time.RFC3339), Tunnel: api.TunnelTransport},
		{Program: "unknown", Path: "/usr/sbin/tailscaled", Addr: "198.51.100.9", Port: 443, Protocol: "tcp", BytesSent: 3000, LastSeen: t0.Format(time.RFC3339)},
		{Program: "unknown", Path: "/usr/sbin/openvpn", Addr: "203.0.113.8", Port: 1194, Protocol: "udp", BytesSent: 8000, LastSeen: t0.Format(time.RFC3339), Tunnel: api.TunnelTransport},
	}
	m, _ := pressKey(tunnelModel(t, t0, true, entries), "v", t0.Add(time.Second))
	scr := Render(m, t0.Add(time.Second))
	assertFits(t, scr, 80)
	got := flattenScreen(scr)
	var labels []string
	for _, l := range strings.Split(got, "\n")[4:] {
		if f := strings.Fields(l); len(f) > 2 && strings.HasPrefix(f[0], "/usr") {
			labels = append(labels, strings.Join(f[:2], " "))
		}
	}
	if len(labels) != 3 || labels[0] == labels[1] || !strings.HasSuffix(labels[0], "[T]") || !strings.HasSuffix(labels[1], "[T]") {
		t.Fatalf("sources %q: want two transport sources told apart, then tailscaled's own\n%s", labels, got)
	}
	assertContainsAll(t, got, "tunnel transport included: 17K from 2 programs   v: leave out")
	assertGolden(t, "tunnel_graph_carriers", got)
}
