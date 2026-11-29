// trace_fixture_test.go: the models and readers the trace tests share (trace_test.go): two
// traced curls, one no rule names and one with up to three rules, and the pane's last lines.
package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/clean"
	"github.com/norandom/snitch/internal/conf"
)

// The two traced event lines of the API reference (examples/api.md, event): a build tool's
// curl under npm (the program the rules file names for node) under bash under a terminal, and
// a chain of eight ancestors that goes on above its last step.
var (
	designTrace = []api.TraceStep{{Pid: 4100, Program: "npm", Path: "/usr/bin/node"},
		{Pid: 3990, Path: "/usr/bin/bash"}, {Pid: 3801, Path: "/usr/bin/konsole"}}
	cutTrace = []api.TraceStep{{Pid: 5119, Path: "/usr/bin/make"}, {Pid: 5118, Path: "/bin/sh"},
		{Pid: 5117, Path: "/usr/bin/python3"}, {Pid: 5116, Path: "/bin/sh"}, {Pid: 5115, Path: "/usr/bin/ninja"},
		{Pid: 5114, Path: "/bin/sh"}, {Pid: 5113, Path: "/usr/bin/cmake"}, {Pid: 5112, Path: "/usr/bin/bash"}}
)

// traceAt is when the screen of a trace model is read: after its last key.
const traceAt = 4 * time.Second

// curlDenied is the path-named curl of the reference's example, denied: no rule names it.
func curlDenied(t0 time.Time, trace []api.TraceStep, cut bool) api.Entry {
	return api.Entry{Program: "unknown", Path: "/usr/bin/curl", Comm: "curl", Addr: "203.0.113.7", Port: 443,
		Protocol: "tcp", DenyCount: 4, LastSeen: t0.Format(time.RFC3339), LastBlocked: t0.Format(time.RFC3339),
		Verdict: "deny-default", Trace: trace, TraceCut: cut}
}

// curlRuled is the configured curl of the overview golden, allowed by its rule.
func curlRuled(t0 time.Time, trace []api.TraceStep, cut bool) api.Entry {
	return api.Entry{Program: "curl", Path: "/usr/bin/curl", Addr: "1.1.1.1", Name: "api.example.com", Port: 443,
		Protocol: "tcp", AllowCount: 12, BytesSent: 4096, Rate: 512, LastSeen: t0.Format(time.RFC3339),
		LastAllowed: t0.Format(time.RFC3339), Verdict: "allow-rule", Trace: trace, TraceCut: cut}
}

// openToLeaf opens the program row titled prog and the group or name row under it, and leaves
// the cursor on the leaf titled leaf (a key a second, clear of the burst guard).
func openToLeaf(t *testing.T, m Model, prog, leaf string, t0 time.Time) Model {
	t.Helper()
	m = selectRow(t, m, prog, true, t0.Add(time.Second))
	for i, key := range []string{"down", "enter", "down"} {
		m, _ = pressKey(m, key, t0.Add(time.Duration(i+2)*time.Second))
	}
	if cur, _ := m.currentRow(); string(cur.Title) != leaf {
		t.Fatalf("cursor on %q, want the address row %q", cur.Title, leaf)
	}
	return m
}

// traceModel is the overview of a path-named curl no rule names, carrying the given trace, and
// of sshd, which has no trace: the cursor is on curl's address.
func traceModel(t *testing.T, t0 time.Time, trace []api.TraceStep, cut bool) Model {
	t.Helper()
	last := t0.Add(-time.Minute).Format(time.RFC3339)
	sshd := api.Entry{Program: "sshd", Path: "/usr/sbin/sshd", Addr: "9.9.9.9", Port: 22, Protocol: "tcp",
		AllowCount: 2, BytesSent: 300, LastSeen: last, LastAllowed: last, Verdict: "allow-rule"}
	progs := []api.ProgramView{{Name: "sshd", Paths: []string{"/usr/sbin/sshd"}, Resolved: true, Executables: 1}}
	m := overviewModel(t, t0, traceOptions(), api.Status{Running: true, Mode: "monitor"}, nil, progs,
		[]api.Entry{curlDenied(t0, trace, cut), sshd})
	return openToLeaf(t, m, "/usr/bin/curl", "203.0.113.7:443 tcp", t0)
}

// curlRules are the two rules of the overview golden and a third, for curl.
var curlRules = []api.RuleView{
	{Id: 1, Program: "curl", To: "api.example.com", Protocol: "tcp", Port: 443, Verdict: "allow", Note: "api traffic", Source: "/etc/snitch/rules.toml"},
	{Id: 2, Program: "curl", To: "9.9.9.9/32", Protocol: "tcp", Port: 443, Verdict: "deny", Note: "snitch tui 2026-11-26 11:59", Source: "/etc/snitch/rules.d/local.toml"},
	{Id: 3, Program: "curl", To: "8.8.8.8/32", Protocol: "udp", Port: 53, Verdict: "deny", Source: "/etc/snitch/rules.d/local.toml"},
}

// ruledTraceModel is the overview of the configured curl with the first n of curlRules,
// carrying the given trace: the cursor is on its address.
func ruledTraceModel(t *testing.T, t0 time.Time, trace []api.TraceStep, cut bool, n int) Model {
	t.Helper()
	progs := []api.ProgramView{{Name: "curl", Paths: []string{"/usr/bin/curl"}, Resolved: true, Executables: 1}}
	st := api.Status{Running: true, Mode: "monitor", Rules: api.RulesSummary{Overlay: "/etc/snitch/rules.d/local.toml"}}
	m := overviewModel(t, t0, traceOptions(), st, curlRules[:n], progs, []api.Entry{curlRuled(t0, trace, cut)})
	return openToLeaf(t, m, "curl", "1.1.1.1:443 tcp", t0)
}

func traceOptions() Options {
	return Options{Conf: conf.Default(), Loc: time.UTC, Socket: clean.Const("/run/snitch/snitch.sock")}
}

// detailPane is the detail pane of a flattened screen: the lines between its two separators.
func detailPane(screen string) []string {
	lines := strings.Split(screen, "\n")
	first := -1
	for i, l := range lines {
		if l == "" || strings.Trim(l, "─") != "" {
			continue
		}
		if first >= 0 {
			return lines[first+1 : i]
		}
		first = i
	}
	return nil
}

// lastThree are the pane's lines from the mode line's place on, as the screen shows them.
func lastThree(t *testing.T, m Model, now time.Time) []string {
	t.Helper()
	pane := detailPane(flattenScreen(Render(m, now)))
	if len(pane) != 7 {
		t.Fatalf("the pane has %d lines, want 7:\n%s", len(pane), flattenScreen(Render(m, now)))
	}
	return pane[4:]
}
