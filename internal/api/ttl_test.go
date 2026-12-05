// ttl_test.go: the time-to-live of rule.add (desktop-split Req 4.4; design "temporary store",
// "API additions"): accepted from 1m to 24h in whole seconds, refused otherwise with a message
// that names the field and the reason and quotes nothing; refused on every other type; a
// request without it decoded and encoded as before; the same bounds as the configuration's
// temporary key; and the version rule a client follows before it sends one.
package api

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/conf"
)

func ruleAddWithTTL(ttl string) string {
	return `{"type":"rule.add","id":4,"program":"curl","to":"203.0.113.7","verdict":"deny","ttl":` + ttl + `}`
}

func TestParseAcceptsTTLWithinTheBounds(t *testing.T) {
	for s, want := range map[string]time.Duration{"1m": time.Minute, "60s": time.Minute, "15m": 15 * time.Minute,
		"1h30m": 90 * time.Minute, "23h59m59s": 24*time.Hour - time.Second, "24h": 24 * time.Hour, "86400s": 24 * time.Hour} {
		req, perr := Parse([]byte(ruleAddWithTTL(`"` + s + `"`)))
		if perr != nil || req.TTL != s {
			t.Fatalf("%s: got %+v %+v", s, req, perr)
		}
		if d, err := ParseTTL(req.TTL); err != nil || d != want {
			t.Fatalf("%s: ParseTTL %v %v, want %v", s, d, err, want)
		}
		if line := string(Encode(req)); !strings.HasSuffix(line, `"verdict":"deny","ttl":"`+s+`"}`+"\n") {
			t.Fatalf("%s: re-encoded as %s", s, line)
		}
	}
}

const (
	wantRange  = "ttl: must be between 1m and 24h"
	wantWhole  = "ttl: must be whole seconds"
	wantSyntax = "ttl: not a duration such as 15m or 1h30m"
	wantType   = `ttl: must be a string such as "15m"`
)

// rejectedTTLs are wire values of ttl and the error each gets.
var rejectedTTLs = []struct{ ttl, want string }{
	{`"59s"`, wantRange}, {`"0s"`, wantRange}, {`"0"`, wantRange}, {`"-1m"`, wantRange},
	{`"-24h"`, wantRange}, {`"24h0m1s"`, wantRange}, {`"25h"`, wantRange}, {`"2562047h"`, wantRange},
	{`"1m0.5s"`, wantWhole}, {`"90.5s"`, wantWhole}, {`"1m1ms"`, wantWhole}, {`"-0.5s"`, wantWhole},
	{`""`, wantSyntax}, {`"15"`, wantSyntax}, {`"1d"`, wantSyntax}, {`"forever"`, wantSyntax},
	{`" 15m"`, wantSyntax}, {`"9999999999999999999h"`, wantSyntax},
	{`"` + strings.Repeat("9", 60000) + `h"`, wantSyntax},
	{`900`, wantType}, {`15.5`, wantType}, {`null`, wantType}, {`true`, wantType},
	{`["15m"]`, wantType}, {`{"m":15}`, wantType},
}

// Zero, negative, fractional, out of range, malformed, absurdly long and wrongly typed values
// are refused with the request's id; the message is one of four fixed texts.
func TestParseRejectsTTLOutsideTheBounds(t *testing.T) {
	for _, c := range rejectedTTLs {
		req, perr := Parse([]byte(ruleAddWithTTL(c.ttl)))
		label := c.ttl[:min(len(c.ttl), 24)]
		if perr == nil || perr.Type != "error" || perr.Id != 4 || perr.Error != c.want || req != (Request{}) {
			t.Fatalf("%s: got %+v %+v, want %q", label, req, perr, c.want)
		}
	}
}

// A ttl on any other type is refused: only a rule addition can be temporary.
func TestParseRejectsTTLOnOtherTypes(t *testing.T) {
	for _, line := range []string{`{"type":"status","id":4`, `{"type":"rules","id":4`, `{"type":"snapshot","id":4,"window":"15m"`,
		`{"type":"subscribe","id":4`, `{"type":"trial","id":4,"duration":"10m"`, `{"type":"keep","id":4`,
		`{"type":"rule.remove","id":4,"program":"curl","to":"1.1.1.1"`} {
		for _, ttl := range []string{`"15m"`, `null`, `""`} {
			_, perr := Parse([]byte(line + `,"ttl":` + ttl + `}`))
			if perr == nil || perr.Id != 4 || perr.Error != "ttl: only rule.add takes a time-to-live" {
				t.Fatalf("%s with ttl %s: got %+v", line, ttl, perr)
			}
		}
	}
}

// A request without a ttl decodes with none and encodes byte for byte as before the field
// existed (the encoding below is the one the codec produced before this change).
func TestParseWithoutTTLUnchanged(t *testing.T) {
	for _, line := range apiExamples {
		if strings.Contains(line, `"ttl"`) {
			continue // the temporary examples
		}
		if req, perr := Parse([]byte(line)); perr != nil || req.TTL != "" || strings.Contains(string(Encode(req)), "ttl") {
			t.Fatalf("%s: %+v %+v", line, req, perr)
		}
	}
	req, _ := Parse([]byte(`{"type": "rule.add", "id": 12, "program": "curl", "to": "9.9.9.9/32", "proto": "tcp", "port": 443, "verdict": "deny", "note": "api check"}`))
	want := `{"type":"rule.add","id":12,"program":"curl","to":"9.9.9.9/32","proto":"tcp","port":443,"verdict":"deny","note":"api check"}` + "\n"
	if got := string(Encode(req)); got != want {
		t.Fatalf("re-encoded\n got %s\nwant %s", got, want)
	}
}

// The configuration's temporary key (internal/conf) and the wire's ttl accept the same values:
// neither package may import the other, so the equality is pinned here.
func TestTTLBoundsMatchTheConfiguration(t *testing.T) {
	values := []string{"1m", "60s", "15m", "1h30m", "24h", "86400s", "59s", "0s", "-1m", "24h0m1s", "25h",
		"1m0.5s", "90.5s", "1m1ms", "", "15", "1d", "forever", "9999999999999999999h"}
	for _, v := range values {
		cfg, err := conf.Load(func() ([]byte, error) { return []byte(`temporary = "` + v + `"`), nil })
		if err != nil {
			t.Fatalf("%q: %v", v, err)
		}
		d, perr := ParseTTL(v)
		if (cfg.Problem(conf.KeyTemporary) == nil) != (perr == nil) || perr == nil && cfg.Temporary != d {
			t.Fatalf("%q: configuration %v %v, wire %v %v", v, cfg.Temporary, cfg.Problem(conf.KeyTemporary), d, perr)
		}
	}
	if TTLMin != time.Minute || TTLMax != 24*time.Hour {
		t.Fatalf("bounds %v..%v", TTLMin, TTLMax)
	}
}

// AcceptsTTL: a client sends a ttl only to a daemon whose version is at least TTLSince. The
// numeric core decides, with or without the "v" of a release tag; a suffix after "-" or "+"
// is ignored; "dev" and anything else unreadable count as too old.
func TestAcceptsTTL(t *testing.T) {
	if TTLSince != "1.4.0" || !AcceptsTTL(TTLSince) || !AcceptsTTL("v"+TTLSince) {
		t.Fatalf("TTLSince = %q", TTLSince)
	}
	for v, want := range map[string]bool{"v1.4.0": true, "1.4.0": true, "v1.4.1": true, "v1.5.0": true, "v1.10.0": true,
		"v2.0.0": true, "v10.0.0": true, "v1.4.0-rc1": true, "v1.4.0+meta": true, "v1.3.0": false, "v1.3.9": false,
		"v1.3.0-split": false, "v0.9.0": false, "v0.40.0": false, "dev": false, "": false, "v1.4": false, "v1": false,
		"v1.4.0.1": false, "V1.4.0": false, "vv1.4.0": false, "v1.-4.0": false, "v1.+4.0": false, "v1..0": false,
		"v99999999999999999999.0.0": false, "garbage": false, " v1.4.0": false} {
		if got := AcceptsTTL(v); got != want {
			t.Fatalf("AcceptsTTL(%q) = %v, want %v", v, got, want)
		}
	}
}

// The write-gate fact: absent from the encoding while false (so an older client and the
// status golden see no difference), under its name once set, false in an older daemon's line.
func TestStatusWriteGateAbsentUntilSet(t *testing.T) {
	for _, k := range keysOf(t, fullStatus()) {
		if k == "writeGate" {
			t.Fatal("an unset write-gate fact is encoded")
		}
	}
	if !strings.HasSuffix(string(Encode(Status{WriteGate: true})), `"writeGate":true}`+"\n") {
		t.Fatalf("set: %s", Encode(Status{WriteGate: true}))
	}
	var back Status
	if err := json.Unmarshal([]byte(statusGolden), &back); err != nil || back.WriteGate {
		t.Fatalf("older daemon: %+v %v", back, err)
	}
}

// No code of this module sets the write-gate fact (tasks.md: no task of desktop-split sets it):
// a source guard over every non-test Go file for an assignment or a composite-literal key.
// Not caught: a set through reflection or a decoded line.
func TestNothingSetsWriteGate(t *testing.T) {
	set := regexp.MustCompile(`WriteGate\s*(:[^=]|=[^=])`)
	for _, path := range moduleSources(t) {
		if src, err := os.ReadFile(path); err != nil || set.Match(src) {
			t.Errorf("%s sets Status.WriteGate (%v)", path, err)
		}
	}
}

// moduleSources lists the module's non-test Go files outside hidden directories (.git, and
// .dagger: the pipeline's own module).
func moduleSources(t *testing.T) []string {
	var paths []string
	err := filepath.WalkDir("../..", func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && path != "../.." && strings.HasPrefix(d.Name(), "."):
			return fs.SkipDir
		case !d.IsDir() && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go"):
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil || len(paths) < 100 {
		t.Fatalf("walk: %d files, %v", len(paths), err)
	}
	return paths
}

// The reference's ttl examples (examples/api.md, rule.add and status) are the wire: the
// request lines are apiExamples verbatim and the refusal is Parse's for the id-15 line; the
// writeGate fragment decodes into Status and encodes back to the same bytes.
func TestDocumentTTLExamples(t *testing.T) {
	raw, err := os.ReadFile(apiDocument)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	block := func(s string) bool { return strings.Contains(doc, "```json\n"+s+"\n```") }
	const refusal = `{"type": "error", "id": 15, "error": "ttl: not a duration such as 15m or 1h30m"}`
	var want Error
	if err := json.Unmarshal([]byte(refusal), &want); err != nil || !block(refusal) {
		t.Fatalf("%s lacks the refusal example (%v)", apiDocument, err)
	}
	for _, line := range apiExamples {
		_, perr := Parse([]byte(line))
		refused := perr != nil && *perr == want
		if strings.Contains(line, `"ttl"`) && (!block(line) || strings.Contains(line, `"id": 15`) != refused) {
			t.Fatalf("%s: example %s is not the wire's (%+v)", apiDocument, line, perr)
		}
	}
}

func TestDocumentWriteGateExample(t *testing.T) {
	doc, err := os.ReadFile(apiDocument)
	if err != nil {
		t.Fatal(err)
	}
	const fragment = `"writeGate": true`
	var st Status
	if err := json.Unmarshal([]byte("{"+fragment+"}"), &st); err != nil || !strings.Contains(string(doc), "```json\n"+fragment+"\n```") ||
		!strings.HasSuffix(string(Encode(st)), `"writeGate":true}`+"\n") {
		t.Fatalf("%s: the writeGate example is not the wire's (%v)", apiDocument, err)
	}
}
