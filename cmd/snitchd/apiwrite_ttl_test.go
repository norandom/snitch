package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/rules"
)

func temporaryFixture(t *testing.T, body string) (*editFixture, *reloader, *time.Time) {
	x := newEditFixture(t, body)
	x.d.cfg.stateDir = x.dir
	now := time.Now().UTC()
	r, _ := newReloader(t, x.base, &recorder{})
	r.st = &x.d.st
	r.overlay = x.overlay
	r.now = func() time.Time { return now }
	r.load = x.d.loadEffective
	x.d.temp.clock = r.clock
	r.fallback = x.d.fallbackTemporary
	return x, r, &now
}

func TestTemporaryExpiry(t *testing.T) {
	x, r, now := temporaryFixture(t, baseCurl)
	req := add("curl", "1.1.1.1", "tcp", 443, "deny")
	req.TTL = "1m"
	x.must(req)
	path := filepath.Join(x.dir, "temporary.json")
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("file %v: %v", info, err)
	}
	if x.overlayText() != "" {
		t.Fatal("temporary rule written to overlay")
	}
	tick := x.d.temporaryTick(r)
	*now = now.Add(59 * time.Second)
	if err := tick(context.Background()); err != nil || r.st.current().res.File.Rules[0].Source != rules.SourceTemporary {
		t.Fatal("not applied", err)
	}
	x.d.temp.entries = nil
	x.d.restoreTemporary(*now, uint32(os.Getuid()))
	if len(x.d.temp.entries) != 1 {
		t.Fatal("missing after restart")
	}
	*now = now.Add(time.Second)
	if err := tick(context.Background()); err != nil || r.st.current().res.File.Rules[0].Verdict != rules.Allow {
		t.Fatal("did not expire", err)
	}
}

func TestTemporaryReplaceAndRemove(t *testing.T) {
	x, _, now := temporaryFixture(t, baseCurl)
	req := add("curl", "1.1.1.1", "tcp", 443, "deny")
	x.must(req)
	before := x.overlayText()
	req.Verdict = "allow"
	req.TTL = "1m"
	x.must(req)
	req.TTL = "90s"
	text, err := x.edit(req)
	if err != nil || !strings.Contains(text, "replaced") || len(x.d.temp.entries) != 1 || !x.d.temp.entries[0].Until.Equal(now.Add(90*time.Second)) {
		t.Fatal(text, err)
	}
	req.Proto = "any"
	if _, err := x.edit(req); err == nil {
		t.Fatal("overlap")
	}
	text, err = x.edit(remove("curl", "1.1.1.1", "tcp", 443))
	if err != nil || !strings.Contains(text, "temporary") || x.overlayText() != before || len(x.d.temp.entries) != 0 {
		t.Fatal(text, err)
	}
}

func TestTemporaryPathRestart(t *testing.T) {
	x, r, now := temporaryFixture(t, baseCurl)
	req := byPath(x.exe("app"), "9.9.9.9")
	req.TTL = "2m"
	x.must(req)
	req.To = "8.8.8.8"
	x.must(req)
	x.d.temp.entries = nil
	x.d.restoreTemporary(*now, uint32(os.Getuid()))
	if !r.reload(true) || len(r.st.current().res.File.Programs) != 2 || x.overlayText() != "" {
		t.Fatal("path after restart")
	}
	x.d.restoreTemporary(now.Add(2*time.Minute), uint32(os.Getuid()))
	if !r.reload(true) || len(r.st.current().res.File.Programs) != 1 {
		t.Fatal("stale program")
	}
}

func TestTemporaryCorrupt(t *testing.T) {
	x, _, now := temporaryFixture(t, baseCurl)
	path := filepath.Join(x.dir, "temporary.json")
	if err := os.WriteFile(path, []byte("["), 0600); err != nil {
		t.Fatal(err)
	}
	x.d.restoreTemporary(*now, uint32(os.Getuid()))
	if matches, _ := filepath.Glob(path + ".corrupt-*"); len(matches) != 1 {
		t.Fatal("not quarantined")
	}
}

func TestTemporaryWiderDeny(t *testing.T) {
	x, _, _ := temporaryFixture(t, strings.NewReplacer("tcp", "any", "allow", "deny").Replace(baseCurl))
	req := add("curl", "1.1.1.1", "tcp", 443, "allow")
	req.TTL = "1m"
	if _, err := x.edit(req); err == nil {
		t.Fatal("removed wider deny")
	}
}

func TestTemporaryExpiryWithBrokenFiles(t *testing.T) {
	x, r, now := temporaryFixture(t, baseCurl)
	req := add("curl", "1.1.1.1", "tcp", 443, "deny")
	req.TTL = "1m"
	x.must(req)
	tick := x.d.temporaryTick(r)
	if err := tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(x.base, []byte("["), 0600); err != nil {
		t.Fatal(err)
	}
	x.d.cfg.stateDir = x.base // also force the expiry rewrite to fail
	*now = now.Add(time.Minute)
	if err := tick(context.Background()); err != nil || r.st.current().res.File.Rules[0].Verdict != rules.Allow {
		t.Fatal("expired rule survived invalid base or failed rewrite", err)
	}
	if _, err := r.rulesError(); err == nil {
		t.Fatal("bad base must remain visible")
	}
}

func TestTemporaryProgramAcrossReload(t *testing.T) {
	x, r, _ := temporaryFixture(t, baseCurl)
	path := x.exe("tool")
	req := byPath(path, "1.1.1.1")
	req.TTL = "1m"
	x.must(req)
	if !r.reload(true) {
		t.Fatal("reload")
	}
	if text, err := x.edit(req); err != nil || !strings.Contains(text, "replaced") {
		t.Fatal(text, err)
	}
	req.To = "2.2.2.2"
	x.must(req)
	req.TTL = ""
	if _, err := x.edit(req); err == nil {
		t.Fatal("permanent declaration duplicates temporary path")
	}
	if _, err := x.edit(add("tool", "3.3.3.3", "", 0, "deny")); err == nil || x.overlayText() != "" {
		t.Fatal("permanent overlay refers to temporary-only program")
	}
}

func TestTemporaryRestoreSafety(t *testing.T) {
	x, _, now := temporaryFixture(t, baseCurl)
	path := x.d.temporaryPath()
	valid := `{"program":"curl","to":"1.1.1.1","verdict":"deny","until":"` + now.Add(time.Hour).Format(time.RFC3339) + `"}`
	future := strings.Replace(valid, now.Add(time.Hour).Format(time.RFC3339), now.Add(25*time.Hour).Format(time.RFC3339), 1)
	data := []byte("[" + valid + "," + future + ",{},null]")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	x.d.restoreTemporary(*now, uint32(os.Getuid()))
	if len(x.d.temp.entries) != 1 {
		t.Fatal("unexpected restored rules")
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	x.d.restoreTemporary(*now, uint32(os.Getuid()))
	if len(x.d.temp.entries) != 0 {
		t.Fatal("unsafe permissions")
	}
}

func TestTemporaryOverlapAfterFileEdit(t *testing.T) {
	x, r, _ := temporaryFixture(t, baseCurl)
	req := add("curl", "9.9.9.9", "tcp", 443, "deny")
	req.TTL = "1m"
	x.must(req)
	anyProto := add("curl", "9.9.9.9", "any", 443, "deny")
	if _, err := x.edit(anyProto); err == nil || x.overlayText() != "" {
		t.Fatal("wider deny shadowed")
	}
	external := strings.NewReplacer("1.1.1.1", "9.9.9.9", "tcp", "any", "allow", "deny").Replace(baseCurl)
	if err := os.WriteFile(x.base, []byte(external), 0600); err != nil {
		t.Fatal(err)
	}
	if !r.reload(true) || r.st.current().res.File.Rules[0].Source != x.base {
		t.Fatal("did not fall back to permanent file")
	}
}
