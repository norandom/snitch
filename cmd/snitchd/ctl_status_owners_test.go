package main

import (
	"slices"
	"strings"
	"testing"
)

// desktop-split 2.3 (Req 5.4): `snitchd status` prints the owners fact when the record has it,
// between dns and version like the record, and nothing of it when the record does not (a daemon
// without owner lookups); the usage names the key.
func TestStatusPrintsTheOwnersLineWhenTheRecordHasIt(t *testing.T) {
	f := newFake(nil)
	f.rec = fullRecord
	f.rec.Owners = "miss 3 since 2026-11-29T10:00:00Z; iterator loaded"
	code, out, errw := f.run(t, "status")
	if code != 0 || errw != "" {
		t.Fatalf("exit %d err %q, want 0 and nothing on stderr", code, errw)
	}
	if got, want := line(out, "owners:"), "owners:    miss 3 since 2026-11-29T10:00:00Z; iterator loaded"; got != want {
		t.Fatalf("owners line %q, want %q", got, want)
	}
	lines := strings.Split(out, "\n")
	owners, version := slices.Index(lines, line(out, "owners:")), slices.Index(lines, line(out, "version:"))
	if owners < 0 || version < 0 || owners > version {
		t.Fatalf("owners must come before version:\n%s", out)
	}
	f.rec.Owners = "miss 1 since 2026-11-29T10:00:00Z; iterator unavailable: load program: operation not permitted"
	if _, out, _ = f.run(t, "status"); !strings.Contains(line(out, "owners:"), "iterator unavailable: load program") {
		t.Fatalf("the unavailable form:\n%s", out)
	}
	f.rec = fullRecord
	if _, out, _ = f.run(t, "status"); line(out, "owners:") != "" {
		t.Fatalf("no owners fact in the record, no line:\n%s", out)
	}
}

func TestStatusUsageNamesTheOwnersKey(t *testing.T) {
	f := newFake(nil)
	code, out, errw := f.run(t, "status", "-h")
	if code != 0 || out != "" || !strings.Contains(errw, "owners:") {
		t.Fatalf("exit %d out %q err %q", code, out, errw)
	}
}
