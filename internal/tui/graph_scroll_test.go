package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/conf"
)

// fullGraphEntries fills the graph to its bounds: more sources than graphTop, each with more
// destinations than graphPer, so the graph holds ten sources of six destination lines.
func fullGraphEntries(t0 time.Time) []api.Entry {
	ts := t0.Format(time.RFC3339)
	var out []api.Entry
	for p := range 12 {
		for d := range 7 {
			out = append(out, api.Entry{
				Program: fmt.Sprintf("prog%02d", p), Addr: fmt.Sprintf("198.51.%d.%d", p, d),
				Port: 443, Protocol: "tcp", BytesSent: uint64((p+1)*1000 + d), LastSeen: ts,
			})
		}
	}
	return out
}

func fullGraphModel(t *testing.T, t0 time.Time, w, h int) Model {
	t.Helper()
	opts := Options{Conf: conf.Default(), Loc: time.UTC, Egress: true}
	m := overviewModel(t, t0, opts, api.Status{Running: true, Mode: "monitor", Counting: true}, nil, nil, fullGraphEntries(t0))
	m, _ = Update(m, Resize{W: w, H: h}, t0)
	return m
}

func graphLines(m Model, at time.Time) []string {
	return strings.Split(flattenScreen(Render(m, at)), "\n")
}

// A full graph is taller than the terminal: the frame must still fit it (the renderer clips
// what does not), the key line stays the last line, and the scroll keys reach the last source.
func TestGraphFullScrollsToTheLastSource(t *testing.T) {
	t0 := feedTime()
	for _, size := range []struct{ w, h int }{{80, 20}, {80, 24}, {120, 40}} {
		m := fullGraphModel(t, t0, size.w, size.h)
		at := t0
		first := graphLines(m, at)
		if len(first) != size.h || !strings.Contains(first[len(first)-1], "q:quit") {
			t.Fatalf("%dx%d: full graph is %d lines (want %d) ending %q", size.w, size.h, len(first), size.h, first[len(first)-1])
		}
		if strings.Contains(strings.Join(first, "\n"), "prog02") {
			t.Fatalf("%dx%d: last source visible before scrolling; the fixture does not overflow", size.w, size.h)
		}
		at = at.Add(time.Second)
		m, _ = pressKey(m, "down", at)
		if got := graphLines(m, at); got[4] == first[4] || got[4] != first[5] {
			t.Fatalf("%dx%d: down did not move the graph by one line:\nbefore %q\nafter  %q", size.w, size.h, first[4], got[4])
		}
		for range 100 {
			at = at.Add(100 * time.Millisecond)
			m, _ = pressKey(m, "pgdown", at)
		}
		assertLastSourceVisible(t, graphLines(m, at), size.h)
		m, _ = pressKey(m, "home", at.Add(time.Second))
		if got := graphLines(m, at.Add(time.Second)); strings.Join(got, "\n") != strings.Join(first, "\n") {
			t.Fatalf("%dx%d: home did not return to the top:\n%s", size.w, size.h, strings.Join(got, "\n"))
		}
		m, _ = pressKey(m, "end", at.Add(2*time.Second))
		assertLastSourceVisible(t, graphLines(m, at.Add(2*time.Second)), size.h)
	}
}

func assertLastSourceVisible(t *testing.T, lines []string, h int) {
	t.Helper()
	all := strings.Join(lines, "\n")
	if len(lines) != h || !strings.Contains(all, "prog02") || !strings.Contains(all, "198.51.2.2") {
		t.Fatalf("last source not reachable (%d lines, want %d):\n%s", len(lines), h, all)
	}
	if !strings.Contains(lines[len(lines)-1], "q:quit") {
		t.Fatalf("key line lost after scrolling:\n%s", all)
	}
}

// A smaller terminal keeps the overview's cursor row on screen: the resize scrolls the table
// as a movement key would, instead of leaving the cursor below the last row shown.
func TestOverviewResizeKeepsTheCursorVisible(t *testing.T) {
	t0 := feedTime()
	opts := Options{Conf: conf.Default(), Loc: time.UTC}
	m := overviewModel(t, t0, opts, api.Status{Running: true, Mode: "monitor", Counting: true}, nil, nil, fullGraphEntries(t0))
	m, _ = Update(m, Resize{W: 80, H: 40}, t0)
	m, _ = pressKey(m, "end", t0.Add(time.Second))
	m, _ = Update(m, Resize{W: 80, H: 20}, t0.Add(2*time.Second))
	got := flattenScreen(Render(m, t0.Add(2*time.Second)))
	cur, ok := m.currentRow()
	table := strings.Join(strings.Split(got, "\n")[2:2+m.pageSize()], "\n")
	if !ok || !strings.Contains(table, string(cur.Title)) {
		t.Fatalf("cursor row %q not in the table after the resize:\n%s", cur.Title, got)
	}
}
