package main

import (
	"slices"
	"strings"
	"testing"
)

// desktop-split 5.3 (Req 7.1, 7.3): `snitchd status` prints the tunnel facts as `tunnels:` lines,
// the facts first and then the note and each problem, after owners and before version; nothing
// of them when the record has none. The status writer takes the line from its delegate.
func TestStatusPrintsTheTunnelsLines(t *testing.T) {
	f := newFake(nil)
	f.rec = fullRecord
	f.rec.Owners = "miss 0 since 2026-12-05T10:00:00Z; iterator loaded"
	f.rec.Tunnels = "carriers /usr/sbin/tailscaled; held tailscale0; interfaces tailscale0, wg0; holders capabilities present; " +
		"scanned 2026-12-05T10:00:00Z\tnote: kernel WireGuard (wg0): not visible\tproblem: tunnel list /etc/snitch/tunnels ignored: not owned by root"
	code, out, errw := f.run(t, "status")
	if code != 0 || errw != "" {
		t.Fatalf("exit %d err %q", code, errw)
	}
	lines := strings.Split(out, "\n")
	tunnels := slices.DeleteFunc(slices.Clone(lines), func(l string) bool { return !strings.HasPrefix(l, "tunnels:") })
	want := []string{
		"tunnels:   carriers /usr/sbin/tailscaled; held tailscale0; interfaces tailscale0, wg0; holders capabilities present; scanned 2026-12-05T10:00:00Z",
		"tunnels:   note: kernel WireGuard (wg0): not visible",
		"tunnels:   problem: tunnel list /etc/snitch/tunnels ignored: not owned by root",
	}
	if !slices.Equal(tunnels, want) {
		t.Fatalf("tunnels lines\n%q\nwant\n%q", tunnels, want)
	}
	owners, first, version := slices.Index(lines, line(out, "owners:")), slices.Index(lines, want[0]), slices.Index(lines, line(out, "version:"))
	if owners < 0 || !(owners < first && first+2 < version) {
		t.Fatalf("tunnels lines go between owners and version:\n%s", out)
	}
	f.rec.Tunnels = ""
	if _, out, _ = f.run(t, "status"); line(out, "tunnels:") != "" {
		t.Fatalf("no tunnels fact, no line:\n%s", out)
	}
	if _, _, errw = f.run(t, "status", "-h"); !strings.Contains(errw, "tunnels:") {
		t.Fatalf("usage does not name the key: %s", errw)
	}
}

func TestStatusWriterCarriesTheTunnelsFact(t *testing.T) {
	x := newStatusFixture()
	if got := x.w.record(); got.Tunnels != "" {
		t.Fatalf("no delegate, no fact: %q", got.Tunnels)
	}
	x.w.tunnels = func() string {
		return "carriers none; held none; interfaces none; holders capabilities present; scanned none"
	}
	if got := x.w.record(); got.Tunnels != "carriers none; held none; interfaces none; holders capabilities present; scanned none" {
		t.Fatalf("record tunnels %q", got.Tunnels)
	}
}
