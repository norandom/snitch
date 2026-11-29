package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/clean"
	"github.com/norandom/snitch/internal/client"
	"github.com/norandom/snitch/internal/conf"
	"github.com/norandom/snitch/internal/table"
)

// detailLine returns the detail pane's line that starts with label, flattened.
func detailLine(t *testing.T, m Model, now time.Time, label string) string {
	t.Helper()
	for _, l := range Render(m, now).Lines {
		if s := flattenLine(l); strings.HasPrefix(s, label) {
			return s
		}
	}
	t.Fatalf("no detail line starts with %q:\n%s", label, flattenScreen(Render(m, now)))
	return ""
}

func pathRowModel(t *testing.T, t0 time.Time, path string) Model {
	t.Helper()
	entries := []api.Entry{{Program: "unknown", Path: path, Addr: "9.9.9.9", Port: 53, Protocol: "udp", BytesSent: 700, LastSeen: t0.Format(time.RFC3339)}}
	return overviewModel(t, t0, Options{Conf: conf.Default(), Loc: time.UTC}, api.Status{Running: true, Mode: "monitor"}, nil, nil, entries)
}

func TestDetailProgramLinePrintsAPathOnceAndKeepsItsMarks(t *testing.T) {
	t0 := feedTime()
	for _, tc := range []struct{ path, name string }{
		{"/home/user/bin/tool", "tool"},
		{"/opt/google/chrome/chrome", "chrome"},
		{"/home/alice/.cargo/bin/cargo", "cargo"},
		{"/usr/lib/abcdefg/verylongtool", "ve…gtool"}, // a long base name yields to the path (8 cells beside a 29-cell path)
	} {
		m := pathRowModel(t, t0, tc.path)
		m, _ = Update(m, Inspected{Path: tc.path, Loose: true}, t0.Add(time.Second))
		line := detailLine(t, m, t0.Add(time.Second), " program")
		if width := clean.Width(clean.Text(line)); m.size.W != 80 || width > 80 {
			t.Errorf("%s: the program line is %d cells wide at %d columns: %q", tc.path, width, m.size.W, line)
		}
		if !strings.HasSuffix(line, "  [undeclared]  [writable dir]") || strings.Count(line, tc.path) != 1 {
			t.Errorf("%s: program line = %q, want the path once and both marks at its end", tc.path, line)
		}
		if want := " program   " + tc.name + "  " + tc.path; !strings.HasPrefix(line, want) {
			t.Errorf("%s: program line = %q, want it to start with %q", tc.path, line, want)
		}
	}
}

func TestDetailOriginLineOnlyForARowWithAnOrigin(t *testing.T) {
	t0 := feedTime()
	m := originModel(t, t0, false)
	m = selectRow(t, m, "sshd", true, t0.Add(time.Second))
	m = selectRow(t, m, "IP Addresses", true, t0.Add(2*time.Second))
	const inbound = " origin    inbound: bytes of a connection a peer opened to this program"
	const earlier = " origin    earlier: bytes of a socket that existed before the daemon started"
	for title, want := range map[string]string{
		"sshd": "", "IP Addresses": "", "unidentified": "",
		"[inbound]": inbound, "[earlier]": earlier,
	} {
		m = selectRow(t, m, title, false, t0)
		screen := flattenScreen(Render(m, t0))
		if want == "" {
			if !strings.Contains(screen, "\n remote    ") || strings.Contains(screen, " origin    ") {
				t.Errorf("row %q shows %q, want its remote line and no origin line", title, detailLine(t, m, t0, " remote"))
			}
			continue
		}
		if width := clean.Width(clean.Text(want)); width > 80 {
			t.Errorf("the origin line is %d cells wide at 80 columns: %q", width, want)
		}
		if !strings.Contains(screen, "\n"+want) || strings.Contains(screen, " remote    ") {
			t.Errorf("row %q does not show %q in place of the remote line:\n%s", title, want, screen)
		}
	}
}

func TestDetailOfARowWithoutKeysSaysUnidentified(t *testing.T) {
	d := detailOf(New(Options{}), table.Row{})
	if d.program != clean.Text(" program   unidentified  -") || d.origin != "" {
		t.Fatalf("a row without keys = %q / %q, want the unidentified program line and no origin", d.program, d.origin)
	}
}

// staleRowsModel leaves the overview's rows one snapshot behind its store: the window switch
// was answered with other entries, and the rows are rebuilt only on a later tick.
func staleRowsModel(t *testing.T, t0 time.Time) Model {
	t.Helper()
	entries := []api.Entry{
		{Program: "unknown", Path: "/opt/bin/tool", Addr: "9.9.9.9", Port: 53, Protocol: "udp", BytesSent: 700, LastSeen: t0.Format(time.RFC3339)},
		{Program: "sshd", Path: "/usr/sbin/sshd", Origin: api.OriginInbound, BytesSent: 8000, LastSeen: t0.Add(-time.Minute).Format(time.RFC3339)},
	}
	m := overviewModel(t, t0, Options{Conf: conf.Default(), Loc: time.UTC}, api.Status{Running: true, Mode: "monitor"}, nil, nil, entries)
	m = selectRow(t, m, "sshd", true, t0.Add(time.Second))
	m = selectRow(t, m, "IP Addresses", true, t0.Add(2*time.Second))
	m, fx := pressKey(m, "t", t0.Add(3*time.Second))
	snap := mustSend(t, sendsOf(fx), "snapshot")
	other := api.Entry{Program: "dig", Path: "/usr/bin/dig", Addr: "8.8.8.8", Port: 53, Protocol: "udp", LastSeen: t0.Format(time.RFC3339)}
	m, _ = Update(m, client.Answered{Token: snap.Token, Reply: &api.Reply{Ok: true, Window: snap.Req.Window, Entries: []api.Entry{other}}}, t0.Add(3*time.Second))
	for _, r := range m.rows {
		if _, ok := m.store.Get(r.Keys[0]); ok || !m.dirty {
			t.Fatalf("the rows are not stale: store=%d dirty=%v", m.store.Len(), m.dirty)
		}
	}
	return m
}

func TestDetailNamesAStaleRowFromItsKey(t *testing.T) {
	t0 := feedTime()
	m := staleRowsModel(t, t0)
	for title, want := range map[string]string{
		"/opt/bin/tool": " program   tool  /opt/bin/tool  [undeclared]",
		"[inbound]":     " program   sshd  -  [undeclared]",
	} {
		m = selectRow(t, m, title, false, t0)
		if got := detailLine(t, m, t0, " program"); got != want {
			t.Errorf("stale row %q: %q, want %q", title, got, want)
		}
	}
	m = selectRow(t, m, "[inbound]", false, t0)
	if got := detailLine(t, m, t0, " origin"); got != " origin    inbound: bytes of a connection a peer opened to this program" {
		t.Errorf("a stale [inbound] row lost its origin line: %q", got)
	}
}

func TestDetailOfAPathlessAddressRowNamesItsOwnProcess(t *testing.T) {
	t0 := feedTime()
	ts := func(d time.Duration) string { return t0.Add(-d).Format(time.RFC3339) }
	entries := []api.Entry{
		{Program: "unknown", Comm: "curl", Addr: "9.9.9.9", Port: 443, Protocol: "tcp", LastSeen: ts(0)},
		{Program: "unknown", Comm: "dig", Addr: "8.8.8.8", Port: 53, Protocol: "udp", LastSeen: ts(time.Minute)},
	}
	m := overviewModel(t, t0, Options{Conf: conf.Default(), Loc: time.UTC}, api.Status{Running: true, Mode: "monitor"}, nil, nil, entries)
	m = selectRow(t, m, "unidentified (curl)", true, t0.Add(time.Second))
	m = selectRow(t, m, "IP Addresses", true, t0.Add(2*time.Second))
	for title, want := range map[string]string{"9.9.9.9:443 tcp": "unidentified (curl)", "8.8.8.8:53 udp": "unidentified (dig)"} {
		m = selectRow(t, m, title, false, t0)
		if got := detailLine(t, m, t0, " program"); got != " program   "+want+"  -  [undeclared]" {
			t.Errorf("leaf %q: %q, want the program line %q", title, got, want)
		}
	}
}
