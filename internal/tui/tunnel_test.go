package tui

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/clean"
	"github.com/norandom/snitch/internal/conf"
)

// tunnelFixture is a host on a tailnet: firefox reaches two hosts inside tunnels (inner, via
// tailscale0 and via wg0), tailscaled carries firefox's bytes to its peer (transport) and
// talks to its control plane (ordinary), and curl sends outside any tunnel.
func tunnelFixture(t0 time.Time) []api.Entry {
	ts := func(d time.Duration) string { return t0.Add(-d).Format(time.RFC3339) }
	return []api.Entry{
		{Program: "firefox", Path: "/usr/lib/firefox/firefox", Addr: "100.64.0.5", Port: 443, Protocol: "tcp", AllowCount: 4, BytesSent: 40960, Rate: 2048, LastSeen: ts(0), LastAllowed: ts(0), Verdict: "allow-monitor", Tunnel: api.TunnelInner, TunnelVia: "tailscale0"},
		{Program: "firefox", Path: "/usr/lib/firefox/firefox", Addr: "100.64.0.6", Port: 8443, Protocol: "tcp", AllowCount: 1, BytesSent: 2048, LastSeen: ts(20 * time.Second), LastAllowed: ts(20 * time.Second), Verdict: "allow-monitor", Tunnel: api.TunnelInner, TunnelVia: "wg0"},
		{Program: "tailscaled", Path: "/usr/sbin/tailscaled", Addr: "203.0.113.7", Port: 41641, Protocol: "udp", AllowCount: 9, BytesSent: 45056, Rate: 2200, LastSeen: ts(time.Second), LastAllowed: ts(time.Second), Verdict: "allow-monitor", Tunnel: api.TunnelTransport},
		{Program: "tailscaled", Path: "/usr/sbin/tailscaled", Addr: "198.51.100.9", Name: "controlplane.tailscale.com", Port: 443, Protocol: "tcp", AllowCount: 2, BytesSent: 3072, LastSeen: ts(30 * time.Second), LastAllowed: ts(30 * time.Second), Verdict: "allow-monitor"},
		{Program: "curl", Path: "/usr/bin/curl", Addr: "1.1.1.1", Name: "api.example.com", Port: 443, Protocol: "tcp", AllowCount: 12, BytesSent: 4096, Rate: 512, LastSeen: ts(5 * time.Second), LastAllowed: ts(5 * time.Second), Verdict: "allow-rule"},
	}
}

func tunnelModel(t *testing.T, t0 time.Time, egress bool, entries []api.Entry) Model {
	t.Helper()
	opts := Options{Conf: conf.Default(), Loc: time.UTC, Socket: clean.Const("/run/snitch/snitch.sock"), Egress: egress}
	return overviewModel(t, t0, opts, api.Status{Running: true, Mode: "monitor", Counting: true}, nil, nil, entries)
}

// openTo presses keys one a second after t0 and returns the model.
func openTo(t *testing.T, m Model, t0 time.Time, keys ...string) Model {
	t.Helper()
	for i, k := range keys {
		m, _ = pressKey(m, k, t0.Add(time.Duration(i+1)*time.Second))
	}
	return m
}

// assertFits fails when a screen line below the header is wider than w cells, or any line
// carries a control character. The header is older than the marks and may run past the
// terminal's edge, where the renderer cuts it (its socket path comes last).
func assertFits(t *testing.T, scr Screen, w int) {
	t.Helper()
	for i, l := range scr.Lines {
		s := flattenLine(l)
		if n := clean.Width(clean.Text(s)); (i > 0 && n > w) || strings.ContainsAny(s, "\x1b\x07\n\t") {
			t.Fatalf("line %d is %d cells or carries a control character: %q", i+1, n, s)
		}
	}
}

// unclassed is entries as a daemon without the tunnel facts sends them.
func unclassed(entries []api.Entry) []api.Entry {
	out := slices.Clone(entries)
	for i := range out {
		out[i].Tunnel, out[i].TunnelVia = "", ""
	}
	return out
}

// marked renders the overview of entries at 80x24 after keys, with the classes and without
// them, asserts that every word of each line without the classes is still in the same line
// with them (a mark costs no fact), that a marked line is no wider than 80 cells unless the
// line was wider without the marks, and that no two table rows read the same; it returns the
// screen with the classes.
func marked(t *testing.T, entries []api.Entry, keys ...string) string {
	return markedRuled(t, nil, entries, keys...)
}

// markedRuled is marked with the daemon's rules.
func markedRuled(t *testing.T, rules []api.RuleView, entries []api.Entry, keys ...string) string {
	t0 := feedTime()
	at := t0.Add(time.Duration(len(keys)+1) * time.Second)
	build := func(es []api.Entry) Model {
		opts := Options{Conf: conf.Default(), Loc: time.UTC, Socket: clean.Const("/run/snitch/snitch.sock")}
		return openTo(t, overviewModel(t, t0, opts, api.Status{Running: true, Mode: "monitor", Counting: true}, rules, nil, es), t0, keys...)
	}
	with, without := build(entries), build(unclassed(entries))
	got, plain := strings.Split(flattenScreen(Render(with, at)), "\n"), strings.Split(flattenScreen(Render(without, at)), "\n")
	for i, line := range plain {
		if n := clean.Width(clean.Text(got[i])); n > max(80, clean.Width(clean.Text(line))) || strings.ContainsAny(got[i], "\x1b\x07\t") {
			t.Fatalf("line %d is %d cells with the marks, wider than 80 and than without them: %q", i+1, n, got[i])
		}
		words := strings.Fields(got[i])
		for _, w := range strings.Fields(line) {
			if !slices.Contains(words, w) {
				t.Fatalf("line %d lost %q to a mark:\nwithout: %q\nwith:    %q", i+1, w, line, got[i])
			}
		}
	}
	rows := got[2 : 2+with.pageSize()]
	for i, r := range rows {
		if r != "" && slices.Contains(rows[i+1:], r) {
			t.Fatalf("two table rows read the same: %q", r)
		}
	}
	return strings.Join(got, "\n")
}

func TestTunnelOverviewMarksTransportGolden(t *testing.T) {
	got := marked(t, tunnelFixture(feedTime()), "down", "enter", "down", "enter", "down")
	assertContainsAll(t, got, " v tailscaled [transport]", "│ v IP Addresses [transport]", "│ │ T 203.0.113.7:41641 udp",
		"remote    -  addr 203.0.113.7  port 41641  udp  tunnel transport", "mode      monitor", "rule      (none)")
	assertGolden(t, "tunnel_transport", got)
}

func TestTunnelOverviewMarksInnerWithItsInterfaceGolden(t *testing.T) {
	got := marked(t, tunnelFixture(feedTime()), "enter", "down", "enter", "down")
	assertContainsAll(t, got, "│ │ I 100.64.0.5:443 tcp ", "│ │ I 100.64.0.6:8443 tcp ",
		"remote    -  addr 100.64.0.5  port 443  tcp  inner via tailscale0", "mode      monitor")
	assertNotIn(t, got, "firefox [", "IP Addresses [")
	assertGolden(t, "tunnel_inner", got)

	t0 := feedTime()
	wide := openTo(t, tunnelModel(t, t0, false, tunnelFixture(t0)), t0, "enter", "down", "enter", "down")
	wide, _ = Update(wide, Resize{W: 120, H: 24}, t0.Add(10*time.Second))
	scr := Render(wide, t0.Add(10*time.Second))
	assertContainsAll(t, flattenScreen(scr), "│ │   100.64.0.5:443 tcp [via tailscale0]", "│ │   100.64.0.6:8443 tcp [via wg0]")
	assertFits(t, scr, 120)
}

// reviewerCases are the rows of the round-1 review at 80 columns: two IPv4 peers on one port,
// a Tailscale IPv6 inner row, an undeclared carrier with an IPv6 peer, a named transport host.
func reviewerCases(t0 time.Time) []api.Entry {
	ts := func(d time.Duration) string { return t0.Add(-d).Format(time.RFC3339) }
	row := func(prog, path, addr, name string, port uint16, proto, class, via string, age time.Duration) api.Entry {
		return api.Entry{Program: prog, Path: path, Addr: addr, Name: name, Port: port, Protocol: proto, AllowCount: 1,
			BytesSent: 4096, LastSeen: ts(age), LastAllowed: ts(age), Verdict: "allow-monitor", Tunnel: class, TunnelVia: via}
	}
	return []api.Entry{
		row("tailscaled", "/usr/sbin/tailscaled", "203.0.113.7", "", 41641, "udp", api.TunnelTransport, "", 0),
		row("tailscaled", "/usr/sbin/tailscaled", "203.0.113.8", "", 41641, "udp", api.TunnelTransport, "", time.Second),
		row("tailscaled", "/usr/sbin/tailscaled", "203.0.113.9", "vpn.example.net", 443, "tcp", api.TunnelTransport, "", 2*time.Second),
		row("firefox", "/usr/lib/firefox/firefox", "fd7a:115c:a1e0::1234:5678", "", 443, "tcp", api.TunnelInner, "tailscale0", 3*time.Second),
		row("unknown", "/usr/sbin/tailscaled-dev", "2001:db8:85a3::8a2e:370:7334", "", 41641, "udp", api.TunnelTransport, "", 4*time.Second),
	}
}

func TestTunnelMarksCostNoFactAtEightyColumns(t *testing.T) {
	peers := marked(t, reviewerCases(feedTime()), "enter", "down", "enter")
	assertContainsAll(t, peers, "│ │ T 203.0.113.7:41641 udp", "│ │ T 203.0.113.8:41641 udp", "│ > vpn.example.net ")
	host := marked(t, reviewerCases(feedTime()), "enter", "down", "down", "enter", "down")
	assertContainsAll(t, host, "│ v vpn.example.net ", "│ │ T 203.0.113.9:443 tcp", "port 443  tcp  tunnel transport")
	ipv6 := marked(t, reviewerCases(feedTime()), "down", "enter", "down", "enter", "down")
	assertContainsAll(t, ipv6, "│ │ I [fd7a", "addr fd7a:115c:a1e0::1234:5678  port 443  tcp",
		" tunnel    inner via tailscale0")
	carrier := marked(t, reviewerCases(feedTime()), "end", "enter", "down", "enter", "down")
	assertContainsAll(t, carrier, "/usr/sbin/tailscaled-dev ", "│ │ T [2001",
		"addr 2001:db8:85a3::8a2e:370:7334  port 41641  udp", "tunnel transport")
	assertGolden(t, "tunnel_ipv6", ipv6)
	assertGolden(t, "tunnel_undeclared", carrier)
}

func TestTunnelPaneInnerWithoutInterfaceAndOnTheTrafficLine(t *testing.T) {
	entries := tunnelFixture(feedTime())
	entries[0].TunnelVia = ""
	got := marked(t, entries, "enter", "down", "enter", "down")
	assertContainsAll(t, got, "│ │ I 100.64.0.5:443 tcp", "port 443  tcp  inner\n")
	t0 := feedTime()
	wide := openTo(t, tunnelModel(t, t0, false, entries), t0, "enter", "down", "enter", "down")
	wide, _ = Update(wide, Resize{W: 120, H: 24}, t0.Add(10*time.Second))
	assertContainsAll(t, flattenScreen(Render(wide, t0.Add(10*time.Second))), "│ │   100.64.0.5:443 tcp [inner] ")
	entries[0].TunnelVia, entries[0].Name = "wg0", "nas-with-a-long-name.ts.net"
	got = marked(t, entries, "enter", "down", "enter", "down")
	assertContainsAll(t, got, "addr 100.64.0.5  port 443  tcp\n", "last denied -  inner via wg0")
}

func TestTunnelMarksSurviveHostileInterfaceNames(t *testing.T) {
	t0 := feedTime()
	entries := tunnelFixture(t0)
	entries[0].TunnelVia = "\x1b[2Jtailscale0\x07" + strings.Repeat("Z", 400) + "\n\tx"
	entries[1].TunnelVia = "w\x1b]8;;x\x07g"
	entries[4].Tunnel = "bogus"
	m := openTo(t, tunnelModel(t, t0, false, entries), t0, "enter", "down", "enter", "down")
	for _, w := range []int{80, 200} {
		mw, _ := Update(m, Resize{W: w, H: 30}, t0.Add(10*time.Second))
		scr := Render(mw, t0.Add(10*time.Second))
		assertFits(t, scr, w)
		got := flattenScreen(scr)
		if strings.Count(got, "Z") > 2*viaCells || strings.Contains(got, "curl [") {
			t.Fatalf("at %d columns an interface name is longer than %d cells or an unknown class is marked:\n%s", w, viaCells, got)
		}
	}
}

// TestTunnelPaneKeepsTheTraceAndRulesOnTheModeLineFallback: an IPv6 inner row with a trace and
// two rules at 80 columns has no room on the remote or traffic line and no free last line, so
// the class goes after the mode, prefixed tunnel; the trace, the rule and the mode stay whole.
func TestTunnelPaneKeepsTheTraceAndRulesOnTheModeLineFallback(t *testing.T) {
	entries := reviewerCases(feedTime())
	entries[3].Trace = []api.TraceStep{{Pid: 4100, Program: "npm", Path: "/usr/bin/node"}, {Pid: 4000, Path: "/usr/bin/bash"}}
	rules := []api.RuleView{
		{Id: 1, Program: "firefox", To: "example.org", Protocol: "tcp", Port: 443, Verdict: "allow", Source: "/etc/snitch/rules.toml"},
		{Id: 2, Program: "firefox", To: "9.9.9.9/32", Protocol: "tcp", Port: 443, Verdict: "deny", Source: "/etc/snitch/rules.toml"},
	}
	got := markedRuled(t, rules, entries, "down", "enter", "down", "enter", "down")
	assertContainsAll(t, got, "addr fd7a:115c:a1e0::1234:5678  port 443  tcp\n", " mode      monitor  tunnel inner via tailscale0\n",
		" rule      allow example.org tcp/443 (/etc/snitch/rules.toml) (+1 more)", " trace     npm › /usr/bin/bash")
	assertGolden(t, "tunnel_mode_fallback", got)
}
