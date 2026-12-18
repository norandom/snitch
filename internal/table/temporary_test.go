package table

import (
	"github.com/norandom/snitch/internal/api"
	"testing"
)

func TestTemporarySource(t *testing.T) {
	r := Rules{Overlay: testOverlay, Views: []api.RuleView{
		{Id: 9, Program: "curl", To: "0.0.0.0/0", Verdict: "allow", Source: testOverlay},
		{Id: 2, Program: "curl", To: "0.0.0.0/0", Verdict: "deny", Source: "temporary"},
	}}
	c := Cover(r, Key{Who: "curl", Addr: "1.1.1.1"}, "", Address)
	if !c.Found || !c.Temporary || c.Overlay || c.Rule.Id != 2 {
		t.Fatal(c)
	}
	if got := refusalFor(c); got != "blocked by program curl (temporary)" {
		t.Fatal(got)
	}
}
