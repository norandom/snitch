package tui

import (
	"strings"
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

// paneOf renders the forged fixture, changed by edit, after keys at 80 columns and returns the
// detail pane's seven lines.
func paneOf(t *testing.T, edit func([]api.Entry), keys ...string) []string {
	t.Helper()
	t0 := feedTime()
	es := forgedFixture(t0)
	edit(es)
	m := openTo(t, tunnelModel(t, t0, false, es), t0, keys...)
	scr := Render(m, t0.Add(10*time.Second))
	assertFits(t, scr, 80)
	lines := strings.Split(flattenScreen(scr), "\n")
	return lines[9:16]
}

// The carrier's row: its remote line holds the tunnel class; the identity goes after it when it
// fits whole there, else at the end of the traffic line.
func TestExeGoesAfterTheTunnelClassOrToTheTrafficLine(t *testing.T) {
	pane := paneOf(t, func([]api.Entry) {}, "enter", "down", "enter", "down")
	if !strings.HasSuffix(pane[2], "udp  tunnel transport  exe 0:31:1201") {
		t.Fatalf("pane:\n%s", strings.Join(pane, "\n"))
	}
	pane = paneOf(t, func(es []api.Entry) { es[0].Exe = "259:3:12013" }, "enter", "down", "enter", "down")
	if !strings.HasSuffix(pane[2], "udp  tunnel transport") || !strings.HasSuffix(pane[3], "last denied -  exe 259:3:12013") {
		t.Fatalf("pane:\n%s", strings.Join(pane, "\n"))
	}
}

// With a trace on the last line and no room on the remote and traffic lines, the pane shows no
// identity and moves nothing; an identity too long for the free last line is shown nowhere either.
func TestExeIsShownNowhereWithoutRoom(t *testing.T) {
	traced := func(es []api.Entry) {
		for i, n := range []int{30, 31} {
			es[i].Exe, es[i].Trace = strings.Repeat("9", n), []api.TraceStep{{Pid: 7, Path: "/usr/bin/bash"}}
		}
	}
	long := func(es []api.Entry) { es[0].Exe, es[1].Exe = strings.Repeat("8", 75), strings.Repeat("9", 75) }
	for _, edit := range []func([]api.Entry){traced, long} {
		for _, keys := range [][]string{{"enter", "down", "enter", "down", "down"}, {"enter", "down", "enter", "down"}} {
			pane := paneOf(t, edit, keys...)
			if text := strings.Join(pane, "\n"); strings.Contains(text, " exe") || !strings.HasPrefix(pane[4], " mode ") {
				t.Fatalf("pane:\n%s", text)
			}
		}
	}
}

// A row whose title no other row shares shows no identity, though the daemon sent one.
func TestExeOnlyForNumberedRows(t *testing.T) {
	pane := paneOf(t, func(es []api.Entry) { es[1].Path = "/usr/bin/other" }, "enter", "down", "enter", "down")
	if text := strings.Join(pane, "\n"); strings.Contains(text, " exe") || strings.Contains(text, "#1") {
		t.Fatalf("pane:\n%s", text)
	}
}
