package tui

import (
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
)

// exe_test.go: what the terminal UI shows for two executables that report one path to one
// destination, which the daemon keeps as two rows (api.Entry.Exe): the shared-row forgery of
// desktop-split 5.3 against an unnamed tailscaled, and its control plane beside it.

func forgedFixture(t0 time.Time) []api.Entry {
	ts := func(d time.Duration) string { return t0.Add(-d).Format(time.RFC3339) }
	row := func(exe, comm string, bytes uint64, class string, ago time.Duration) api.Entry {
		return api.Entry{Program: "unknown", Path: "/usr/sbin/tailscaled", Addr: "203.0.113.7", Port: 41641, Protocol: "udp",
			AllowCount: 3, BytesSent: bytes, LastSeen: ts(ago), LastAllowed: ts(ago), Verdict: "allow-monitor", Comm: comm, Tunnel: class, Exe: exe}
	}
	return []api.Entry{row("0:31:1201", "tailscaled", 45056, api.TunnelTransport, time.Second), row("0:44:77", "x", 20480, "", 2*time.Second),
		{Program: "curl", Path: "/usr/bin/curl", Addr: "1.1.1.1", Name: "api.example.com", Port: 443, Protocol: "tcp", AllowCount: 12,
			BytesSent: 4096, LastSeen: ts(5 * time.Second), LastAllowed: ts(5 * time.Second), Verdict: "allow-rule"}}
}

// The two rows read apart by their number at 80 columns, the carrier's with its transport mark;
// the pane names the selected one's executable through its numbered title.
func TestTwoExecutablesOfOnePathAreNumberedGolden(t *testing.T) {
	got := marked(t, forgedFixture(feedTime()), "enter", "down", "enter", "down", "down")
	assertContainsAll(t, got, "│ │ T 203.0.113.7:41641 udp #1", "│ │   203.0.113.7:41641 udp #2",
		"path      /usr/sbin/tailscaled › IP Addresses › 203.0.113.7:41641 udp #2")
	assertGolden(t, "exe_rows", got)
}

// The egress graph counts the second executable's bytes as ordinary under the path both report,
// and leaves only the carrier's transport out.
func TestForgersBytesStayInTheGraph(t *testing.T) {
	t0 := feedTime()
	out := flattenScreen(Render(tunnelModel(t, t0, true, forgedFixture(t0)), t0))
	assertContainsAll(t, out, "EGRESS  last 1h   24K sent by 2 programs", "tunnel transport left out: 44K from /usr/sbin/tailscaled",
		" /usr/s…n/tailscaled    20K ", "━▶ 203.0.113.7            20K")
}
