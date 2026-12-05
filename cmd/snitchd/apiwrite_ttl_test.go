// apiwrite_ttl_test.go: until the daemon keeps temporary rules (desktop-split task 4.3), a
// rule.add with a time-to-live is refused before anything is written, so a request for a
// temporary rule never becomes a permanent one; without a ttl rule.add is unchanged (the tests
// of apiwrite_rules_test.go).
package main

import (
	"os"
	"strings"
	"testing"

	"github.com/norandom/snitch/internal/api"
)

func TestApiWriteRuleAddWithTTLRefused(t *testing.T) {
	for _, before := range []string{"", "with an overlay"} {
		x := newEditFixture(t, baseCurl)
		if before != "" {
			x.must(add("curl", "9.9.9.9", "tcp", 53, "deny"))
		}
		was := x.overlayText()
		for _, ttl := range []string{"1m", "15m", "24h"} {
			req := add("curl", "203.0.113.7", "tcp", 443, "deny")
			req.TTL = ttl
			text, err := x.edit(req)
			if text != "" || errText(err) != "ttl: this daemon does not keep temporary rules yet" {
				t.Fatalf("%s, ttl %s: text %q err %v", before, ttl, text, err)
			}
			if x.overlayText() != was {
				t.Fatalf("%s, ttl %s: the overlay changed:\n%s", before, ttl, x.overlayText())
			}
		}
	}
}

// The reference's id-14 example (examples/api.md, rule.add) is the wire: the request line
// decodes with its ttl, and the daemon answers it with the documented error line.
func TestApiWriteRuleAddWithTTLDocumented(t *testing.T) {
	doc, err := os.ReadFile("../../examples/api.md")
	if err != nil {
		t.Fatal(err)
	}
	const line = `{"type": "rule.add", "id": 14, "program": "curl", "to": "203.0.113.7", "proto": "tcp", "port": 443, "verdict": "deny", "ttl": "15m"}`
	req, perr := api.Parse([]byte(line))
	if perr != nil || req.TTL != "15m" || !strings.Contains(string(doc), "```json\n"+line+"\n```") {
		t.Fatalf("request example: %+v %+v", req, perr)
	}
	x := newEditFixture(t, baseCurl)
	_, err = x.edit(req)
	reply := `{"type": "error", "id": 14, "error": "` + errText(err) + `"}`
	if err != errNoTemporary || !strings.Contains(string(doc), "```json\n"+reply+"\n```") || x.overlayText() != "" {
		t.Fatalf("%s does not show the daemon's answer %v", "examples/api.md", err)
	}
}

// The refusal comes first: a ttl request that is wrong in other ways gets the same answer.
func TestApiWriteRuleAddWithTTLRefusedFirst(t *testing.T) {
	x := newEditFixture(t, baseCurl)
	_, err := x.edit(api.Request{Type: "rule.add", Program: "wget", To: "bad..name", Verdict: "maybe", TTL: "15m"})
	if errText(err) != "ttl: this daemon does not keep temporary rules yet" || x.overlayText() != "" {
		t.Fatalf("err %v, overlay %q", err, x.overlayText())
	}
}
