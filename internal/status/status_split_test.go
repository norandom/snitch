package status

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/norandom/snitch/internal/contract"
	"github.com/norandom/snitch/internal/contract/contracttest"
)

// ownersLines are the two forms the daemon writes for the owners key (desktop-split 5.4): a
// loaded iterator, and one it could not load, with its reason.
var ownersLines = []string{"miss 3 since 2026-11-29T10:00:00Z; iterator loaded",
	"miss 1 since 2026-11-29T10:00:00Z; iterator unavailable: load program: operation not permitted"}

// The owners key is optional like dns and placed before version (the preamble's rule for a
// monitoring fact): the lines before it keep their bytes, it round-trips, with or without the
// dns line ahead of it, and a record of an older daemon (no owners) still reads.
func TestRecordOwnersBeforeVersionAndRoundTrips(t *testing.T) {
	for _, owners := range ownersLines {
		for _, dns := range []string{"", "off: flag"} {
			r := full
			r.Owners, r.DNS = owners, dns
			path := statusPath(t)
			if err := Write(path, r); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(path)
			want := fullBody
			if dns != "" {
				want = strings.Replace(want, "version=", "dns="+dns+"\nversion=", 1)
			}
			want = strings.Replace(want, "version=", "owners="+owners+"\nversion=", 1)
			if err != nil || string(b) != want {
				t.Fatalf("body\n%s\n%v\nwant\n%s", b, err, want)
			}
			got, err := Read(path)
			if err != nil || got != r {
				t.Fatalf("round trip %+v, %v; want %+v", got, err, r)
			}
		}
	}
}

// Without owner lookups (byte counting off) the daemon omits the key: the record is the one
// every earlier test pins, and a reader of an older daemon's record sees an empty Owners.
func TestRecordEmptyOwnersIsOmitted(t *testing.T) {
	if body := format(full); strings.Contains(body, "owners=") || body != fullBody {
		t.Fatalf("a record without owners: %s", body)
	}
	path := statusPath(t)
	if err := Write(path, full); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(path); err != nil || got != full || got.Owners != "" {
		t.Fatalf("record without owners reads %+v, %v", got, err)
	}
}

// A reason with a newline could not be read back as one line: the same precondition as the
// other string values. The daemon folds its reason before it gets here.
func TestRecordRejectsANewlineInOwners(t *testing.T) {
	v := contracttest.Panics(t, contract.Precondition, func() {
		_ = Write("/mem/status", Record{Owners: "iterator loaded\nsecond line"})
	})
	if !strings.HasPrefix(v.Msg, "status:") {
		t.Errorf("violation %q does not start with the package name", v.Msg)
	}
}

// The key is known to Read: a body carrying it is not an unknown key, and one that lacks it
// is not missing it; version stays required either way.
func TestReadKnowsTheOptionalOwnersKey(t *testing.T) {
	withOwners := strings.Replace(fullBody, "version=", "owners="+ownersLines[0]+"\nversion=", 1)
	for name, body := range map[string]string{"with owners": withOwners, "without": fullBody} {
		path := filepath.Join(t.TempDir(), "status")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(path); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	path := filepath.Join(t.TempDir(), "status")
	if err := os.WriteFile(path, []byte(strings.Replace(withOwners, "version=v0.2.0\n", "", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); err == nil || !strings.Contains(err.Error(), "version") {
		t.Errorf("a record without version but with owners: %v, want an error naming version", err)
	}
}

// tunnelsValue is the form the daemon writes for the tunnels key (desktop-split 5.3): the facts,
// then a note and a problem, separated by tabs.
const tunnelsValue = "carriers /usr/sbin/tailscaled; held tailscale0; interfaces tailscale0, wg0; holders capabilities present; " +
	"scanned 2026-12-05T10:00:00Z\tnote: kernel WireGuard (wg0): not visible\t" +
	"problem: tunnel list /etc/snitch/tunnels line 3 ignored: not a program name or a clean absolute path"

// The tunnels key is optional and placed after owners, before version: the lines before it keep
// their bytes, its tabs survive the round trip, and a record without it (an older daemon, or
// one without the classification) is the record every earlier test pins.
func TestRecordTunnelsAfterOwnersAndRoundTrips(t *testing.T) {
	r := full
	r.Owners, r.Tunnels = ownersLines[0], tunnelsValue
	path := statusPath(t)
	if err := Write(path, r); err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(fullBody, "version=", "owners="+ownersLines[0]+"\ntunnels="+tunnelsValue+"\nversion=", 1)
	if b, err := os.ReadFile(path); err != nil || string(b) != want {
		t.Fatalf("body\n%s\n%v\nwant\n%s", b, err, want)
	}
	if got, err := Read(path); err != nil || got != r {
		t.Fatalf("round trip %+v, %v; want %+v", got, err, r)
	}
	if body := format(full); strings.Contains(body, "tunnels=") || body != fullBody {
		t.Fatalf("a record without tunnels: %s", body)
	}
	v := contracttest.Panics(t, contract.Precondition, func() {
		_ = Write("/mem/status", Record{Tunnels: "carriers none\nsecond line"})
	})
	if !strings.HasPrefix(v.Msg, "status:") {
		t.Errorf("violation %q does not start with the package name", v.Msg)
	}
}
