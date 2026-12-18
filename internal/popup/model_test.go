package popup

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/table"
)

var now = time.Unix(100, 0)
var open = now.Add(600 * time.Millisecond)

func example() api.Entry {
	return api.Entry{Program: "browser", Addr: "8.8.8.8", Name: "dns.example", Protocol: "tcp", Port: 443, Verdict: "allow-monitor", Trace: []api.TraceStep{{Program: "parent"}, {Pid: 45}}, TraceCut: true}
}

func model(t *testing.T, role api.Role, st api.Status) Model {
	t.Helper()
	q, e, ok := Oldest([]api.Entry{example()}, table.Rules{}, ask.All)
	if !ok {
		t.Fatal("missing question")
	}
	return New(q, e, role, st, now, 15*time.Minute)
}

func TestKeys(t *testing.T) {
	for _, tc := range []struct {
		key string
		a   ask.Answer
		ttl string
	}{
		{"o", ask.Allow, ""}, {"O", ask.Allow, "15m0s"}, {"x", ask.Block, ""}, {"X", ask.Block, "15m0s"},
	} {
		m := model(t, api.Writer, api.Status{Version: "v1.4.0", WriteGate: true})
		if _, ok := m.Key(tc.key, open.Add(-time.Nanosecond)); ok {
			t.Fatal("early", tc.key)
		}
		got, ok := m.Key(tc.key, open)
		want := ask.RuleFor(m.q, tc.a, open)
		want.TTL = tc.ttl
		if !ok || !reflect.DeepEqual(got, want) {
			t.Fatalf("%q = %+v want %+v", tc.key, got, want)
		}
		if _, ok := m.Key(tc.key, open); ok {
			t.Fatal("duplicate send")
		}
		checkRetry(t, m, tc.key)
	}
}

func TestHiddenKeys(t *testing.T) {
	for _, tc := range []struct {
		role api.Role
		st   api.Status
		keys string
	}{
		{api.Reader, api.Status{WriteGate: true, Version: "v1.4.0"}, "oOxX"},
		{api.Writer, api.Status{Version: "v1.4.0"}, "oO"},
		{api.Writer, api.Status{WriteGate: true, Version: "v1.3.0"}, "OX"},
		{api.Writer, api.Status{}, "OXo"},
	} {
		m := model(t, tc.role, tc.st)
		for _, k := range tc.keys + "q?" {
			if _, ok := m.Key(string(k), open); ok || strings.Contains(m.Render(), "["+string(k)+"]") {
				t.Fatalf("%c active: %s", k, m.Render())
			}
		}
		m.Key("esc", now)
		if _, done := m.Done(); done {
			t.Fatal("early escape")
		}
		m.Key("esc", open)
		if code, done := m.Done(); !done || code != 3 {
			t.Fatal("later")
		}
	}
}

func TestReader(t *testing.T) {
	m := model(t, api.Reader, api.Status{})
	m.Operator("al\nice")
	for _, fact := range []string{"browser", "dns.example", "8.8.8.8", "tcp/443", "allow-monitor", "parent › pid 45 … cut", "only al·ice can answer"} {
		if !strings.Contains(m.Render(), fact) {
			t.Fatalf("missing %s in %s", fact, m.Render())
		}
	}
}

func TestPending(t *testing.T) {
	first, second, third := example(), example(), example()
	first.FirstSeen = "2020-03-01T10:00:00Z"
	second.FirstSeen = "2020-03-01T10:01:00Z"
	third.FirstSeen = "2020-03-01T10:02:00Z"
	second.Program, third.Program = "mail", "chat"
	entries := []api.Entry{third, second, first}
	rules := table.Rules{Views: []api.RuleView{{Program: first.Program, To: first.Addr + "/32", Protocol: first.Protocol, Port: int(first.Port), Verdict: "deny"}}}
	q, e, ok := Oldest(entries, rules, ask.All)
	if !ok || e.Program != second.Program {
		t.Fatal(e)
	}
	if _, _, ok := Oldest(entries, rules, ask.Enforce); ok {
		t.Fatal("scope")
	}
	key := q.Key
	key.Who = third.Program
	if _, e, ok := Pending(entries, rules, ask.All, key); !ok || e.Program != third.Program {
		t.Fatal(e)
	}
	key.Who = first.Program
	if _, _, ok := Pending(entries, rules, ask.All, key); ok {
		t.Fatal("covered")
	}
	m := New(q, e, api.Writer, api.Status{}, now, time.Minute)
	m.Rules(rules)
	if _, done := m.Done(); done {
		t.Fatal("unrelated rule")
	}
	rules.Views[0].Program = second.Program
	m.Rules(rules)
	if code, done := m.Done(); !done || code != 0 {
		t.Fatal("covered")
	}
}

func TestUnidentified(t *testing.T) {
	e := example()
	e.Program = ask.Unknown
	q, e, ok := Oldest([]api.Entry{e}, table.Rules{}, ask.All)
	if !ok {
		t.Fatal("missing unidentified facts")
	}
	m := New(q, e, api.Writer, api.Status{}, now, time.Minute)
	if _, ok := m.Key("x", open); ok || !strings.Contains(m.Render(), ask.Unidentified) {
		t.Fatal(m.Render())
	}
}

func TestPendingUsesDaemonFacts(t *testing.T) {
	e := example()
	e.Program, e.Path = ask.Unknown, "/opt/app"
	q, _, ok := Oldest([]api.Entry{e}, table.Rules{}, ask.All)
	if !ok {
		t.Fatal("missing question")
	}
	for _, key := range []ask.Key{{}, {Who: "other", Dest: q.Key.Dest, Proto: q.Key.Proto, Port: q.Key.Port}} {
		if _, _, ok := Pending([]api.Entry{e}, table.Rules{}, ask.All, key); ok {
			t.Fatal("unmatched key selected a row")
		}
	}
	r := table.Rules{Programs: []api.ProgramView{{Name: "app", Paths: []string{e.Path}}}, Views: []api.RuleView{{Program: "app", To: e.Name, Protocol: e.Protocol, Port: int(e.Port), Verdict: "allow"}}}
	if !Covered(q, r) {
		t.Fatal("path covered via name")
	}
	e.Tunnel = api.TunnelTransport
	if _, _, ok := Oldest([]api.Entry{e}, table.Rules{}, ask.All); ok {
		t.Fatal("monitor transport")
	}
	e.Verdict = "deny-default"
	if _, _, ok := Oldest([]api.Entry{e}, table.Rules{}, ask.Enforce); !ok {
		t.Fatal("blocked transport")
	}
}

func checkRetry(t *testing.T, m Model, key string) {
	t.Helper()
	m.Refused("bad\x1b\nrule")
	if !strings.Contains(m.Render(), "bad··rule") {
		t.Fatal(m.Render())
	}
	if _, done := m.Done(); done {
		t.Fatal("refusal quit")
	}
	if _, ok := m.Key(key, open); !ok {
		t.Fatal("retry")
	}
	m.Answered()
	if code, done := m.Done(); !done || code != 0 {
		t.Fatal("answer did not close")
	}
}
