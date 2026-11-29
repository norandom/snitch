// trace_test.go: the detail pane's trace line (desktop-split 6.3, 6.4). A row whose entry
// carries a process trace keeps its mode line and shows the trace on the pane's seventh line
// (blank with at most one rule; else the second rule's, the first then counting the rest),
// rendered as the surfaces render it (ask.Trace) and fitted to the terminal with the mark of a
// cut chain kept; a row without a trace keeps its pane; the pane reads the row's entry in the
// store, not an event line; and a trace is cleaned before it reaches the terminal.
package tui

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/clean"
	"github.com/norandom/snitch/internal/client"
)

// The pane's first rule line at 80 columns, as it reads with one rule (rule1) and with more
// (ruleMore): shortened in the middle so that the count stays within the width.
const (
	rule1    = " rule      allow api.example.com tcp/443 · api traffic (/etc/snitch/rules.toml)"
	ruleMore = " rule      allow api.ex…tcp/443 · api traffic (/etc/snitch/rules.toml) (+%d more)"
	trace3   = " trace     npm › /usr/bin/bash › /usr/bin/konsole"
)

// 6.4: a traced row whose program has no rule keeps its mode line and its "(none)" and shows the
// trace on the seventh line, which was blank. The goldens are this pane for a three-level trace
// and for a cut one.
func TestTraceLineOnTheBlankLineWithoutARule(t *testing.T) {
	t0 := feedTime()
	now := t0.Add(traceAt)
	if got := " trace     " + ask.Trace(designTrace, false); got != trace3 {
		t.Fatalf("the shared rendering changed: %q", got)
	}
	m := traceModel(t, t0, designTrace, false)
	if got := lastThree(t, m, now); strings.Join(got, "\n") != " mode      monitor\n rule      (none)\n"+trace3 {
		t.Fatalf("the pane's last three lines are %q, want mode, (none) and the trace:\n%s", got, flattenScreen(Render(m, now)))
	}
	assertGolden(t, "trace_overview", flattenScreen(Render(m, now)))
	mCut := traceModel(t, t0, cutTrace, true)
	if got := lastThree(t, mCut, now); strings.Join(got, "\n") != " mode      monitor\n rule      (none)\n trace     /usr/bin/make › /bin/sh › /usr/bin/python3 › /bin/sh › … cut" {
		t.Fatalf("a cut trace's last three lines are %q", got)
	}
	assertGolden(t, "trace_cut", flattenScreen(Render(mCut, now)))
}

// A traced row of a program with rules keeps its mode line and its first rule line. With one
// rule the trace takes the blank seventh line; with two or more the second rule's line, and
// the first rule line counts the rules not shown, the whole count within the terminal's width
// (tui 2.5: the count is the only sign of the hidden rules). The golden is the pane with two.
func TestTraceLineByRuleCount(t *testing.T) {
	t0 := feedTime()
	now := t0.Add(traceAt)
	for n, first := range map[int]string{1: rule1, 2: fmt.Sprintf(ruleMore, 1), 3: fmt.Sprintf(ruleMore, 2)} {
		m := ruledTraceModel(t, t0, designTrace, false, n)
		want := []string{" mode      monitor", first, trace3}
		got := lastThree(t, m, now)
		if !slices.Equal(got, want) {
			t.Fatalf("%d rules: the pane's last three lines are %q, want %q", n, got, want)
		}
		if count := fmt.Sprintf(" (+%d more)", n-1); n > 1 && (m.size.W != 80 || !strings.HasSuffix(got[1], count) ||
			clean.Width(clean.Text(got[1])) > m.size.W) {
			t.Fatalf("%d rules at %d columns: %q does not end in %q within the width", n, m.size.W, got[1], count)
		}
		if n == 2 {
			assertGolden(t, "trace_ruled", flattenScreen(Render(m, now)))
		}
	}
}

// Req tui 2.5: the pane shows the daemon's mode whatever the trace. A traced ruled row keeps the
// whole mode text during a trial (the deadline and the time left, which the header cuts at 80
// columns) and in kept enforce with the kill switch set (the kill-switch note).
func TestTracedRuledRowKeepsTheMode(t *testing.T) {
	t0 := feedTime()
	now := t0.Add(traceAt)
	dl := now.Add(9*time.Minute + 30*time.Second)
	for _, c := range []struct {
		st   api.Status
		mode string
	}{
		{api.Status{Running: true, Mode: "enforce", Trial: dl.Format(time.RFC3339Nano)}, "enforce (trial until " + dl.UTC().Format("15:04") + ", 9m30s left)"},
		{api.Status{Running: true, Mode: "enforce", Kept: true, Kill: true}, "enforce (kept) (all allowed: kill switch)"},
	} {
		m, _ := Update(ruledTraceModel(t, t0, designTrace, false, 2), client.Facts{Status: c.st}, now)
		want := []string{" mode      " + c.mode, fmt.Sprintf(ruleMore, 1), trace3}
		if got := lastThree(t, m, now); !slices.Equal(got, want) {
			t.Fatalf("%+v: the pane's last three lines are %q, want %q", c.st, got, want)
		}
	}
}

// A row without a trace keeps its pane: the mode line and the rule lines, for a program no
// rule names and for one with rules. The existing goldens are this case, byte for byte.
func TestRowWithoutATraceKeepsModeAndRuleLines(t *testing.T) {
	t0 := feedTime()
	now := t0.Add(traceAt)
	for name, c := range map[string]struct {
		m    Model
		want string
	}{
		"no rule":   {traceModel(t, t0, nil, false), " mode      monitor\n rule      (none)\n"},
		"one rule":  {ruledTraceModel(t, t0, nil, false, 1), " mode      monitor\n" + rule1 + "\n"},
		"two rules": {ruledTraceModel(t, t0, nil, false, 2), " mode      monitor\n" + rule1 + "\n rule      deny 9.9.9.9/32 tcp/443 · snitch tui 2026-11-26 11:59 (/etc/snitch/rules.d/local.toml)"},
		"cut alone": {traceModel(t, t0, nil, true), " mode      monitor\n rule      (none)\n"},
	} {
		if got := strings.Join(lastThree(t, c.m, now), "\n"); got != c.want {
			t.Fatalf("%s: the pane's last three lines are %q, want %q", name, got, c.want)
		}
	}
}

// 6.3: a chain the kernel cut says so at the end of the line. A chain too long for the line
// shows its nearest steps and ends in the mark that says so and in the cut mark, so the line
// reads as a chain; a wide terminal shows the whole chain.
func TestTraceLineIsFittedAndKeepsTheCutMark(t *testing.T) {
	t0 := feedTime()
	m := traceModel(t, t0, cutTrace, true)
	now := t0.Add(traceAt)
	line := detailLine(t, m, now, " trace")
	want := " trace     /usr/bin/make › /bin/sh › /usr/bin/python3 › /bin/sh › … cut"
	if w := clean.Width(clean.Text(line)); w > 80 || m.size.W != 80 || line != want {
		t.Fatalf("the cut trace line is %d cells at %d columns: %q, want %q", w, m.size.W, line, want)
	}
	wide, _ := Update(m, Resize{W: 200, H: 24}, now)
	if got, want := detailLine(t, wide, now, " trace"), " trace     "+ask.Trace(cutTrace, true); got != want {
		t.Fatalf("at 200 columns: %q, want the whole chain %q", got, want)
	}
}

// A line too long for its room ends as the chain is: in the shared rendering's cut mark when
// the kernel cut it, in a mark for the steps left out, in both at once, and in nothing of the
// kind for a chain that ended by itself; whole steps are left out before a name is shortened.
// None of these names spells cut, so the word stands on a line when the kernel cut the chain
// and at no other time.
func TestFitTraceEndsAsTheChainIs(t *testing.T) {
	long := make([]api.TraceStep, 8)
	for i := range long {
		long[i] = api.TraceStep{Pid: 7000 - i, Path: "/home/user/.local/share/flatpak/app/org.example.Tool/x86_64/stable/bin/tool"}
	}
	one := []api.TraceStep{{Pid: 9, Path: long[0].Path}}
	for _, c := range []struct {
		name, suffix string
		steps        []api.TraceStep
		cut          bool
		room         int
	}{
		{"a chain that fits is the shared rendering", ask.Trace(designTrace, true), designTrace, true, 69},
		{"a long chain that ended by itself", " › …", long, false, 69},
		{"a long chain the kernel cut", " › … cut", long, true, 69},
		{"the first of many steps, too long for the line", " › … cut", long, true, 20},
		{"one step too long, cut", " … cut", one, true, 69},
		{"one step too long, ended by itself", "/tool", one, false, 69},
	} {
		got := string(fitTrace(c.steps, c.cut, c.room))
		if w := clean.Width(clean.Text(got)); w > c.room || !strings.HasSuffix(got, c.suffix) || strings.Contains(got, "cut") != c.cut {
			t.Errorf("%s: %d cells of %d, %q, want it to end with %q", c.name, w, c.room, got, c.suffix)
		}
	}
	if got := string(fitTrace(one, true, 69)); !strings.HasPrefix(got, "/home/user/") || !strings.Contains(got, "…") {
		t.Errorf("a single long step is not shortened in the middle: %q", got)
	}
	// the first step of three, too long: shown alone and shortened, the other two left out
	three := []api.TraceStep{one[0], {Pid: 8, Path: "/bin/sh"}, {Pid: 7, Path: "/usr/bin/make"}}
	if got, want := string(fitTrace(three, true, 69)), "/home/user/.local/shar…rg.example.Tool/x86_64/stable/bin/tool › … cut"; got != want {
		t.Errorf("three steps with a long first one: %q, want %q", got, want)
	}
}

// 6.4: the pane shows the row's trace, which is the entry's in the store. A summary line that
// carries the trace puts it there; an event line's trace does not: a row's trace can be newer
// than the last event line, and a question built from an event and this pane are two views.
func TestTraceLineIsTheRowsTrace(t *testing.T) {
	t0 := feedTime()
	m := traceModel(t, t0, nil, false)
	at := t0.Add(traceAt)
	m, _ = Update(m, client.EventLine{Event: api.Event{Type: "event", Program: "unknown", Path: "/usr/bin/curl",
		Addr: "203.0.113.7", Port: 443, Protocol: "tcp", Verdict: "allow-rule", Trace: cutTrace, TraceCut: true}}, at)
	if got, want := lastThree(t, m, at), []string{" mode      monitor", " rule      (none)", ""}; !slices.Equal(got, want) {
		t.Fatalf("an event line's trace reached the pane: %q, want %q", got, want)
	}
	m, _ = Update(m, client.SummaryLine{Entries: []api.Entry{curlDenied(t0, designTrace, false)}}, at.Add(time.Second))
	m, _ = Update(m, Tick{}, at.Add(2*time.Second))
	if got, want := detailLine(t, m, at.Add(2*time.Second), " trace"), " trace     npm › /usr/bin/bash › /usr/bin/konsole"; got != want {
		t.Fatalf("after the summary line the trace line = %q, want %q", got, want)
	}
}

// A step's name comes from the kernel and from the rules file: the trace line is cleaned like
// the other lines of the pane, so an escape, a line break or a bidi control cannot act on the
// terminal.
func TestTraceLineIsCleaned(t *testing.T) {
	t0 := feedTime()
	steps := []api.TraceStep{{Pid: 1, Program: "ev\x1b[2Jil"}, {Pid: 2, Path: "/tmp/\u202Ewolf"}, {Pid: 3, Path: "/opt/\xff"}}
	m := traceModel(t, t0, steps, false)
	if got, want := detailLine(t, m, t0.Add(traceAt), " trace"), " trace     ev·[2Jil › /tmp/·wolf › /opt/·"; got != want {
		t.Fatalf("trace line = %q, want it cleaned %q", got, want)
	}
}
