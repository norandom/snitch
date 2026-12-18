package main

import (
	"bytes"
	"context"
	"github.com/norandom/snitch/internal/client/clienttest"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/client"
)

func TestWatchArgsAndLock(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	f, err := watchLock()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if code := runWatch(nil, io.Discard); code != 1 {
		t.Fatalf("second watcher returned %d", code)
	}
	path := filepath.Join(home, ".config", "snitch", "config.toml")
	if err := os.WriteFile(path, []byte("terminal = 'wrong'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	terminal := []string{"foot", "--app-id=snitch-ask", "-e"}
	w, err := parseWatch(append([]string{"-api", "/test", "-terminal"}, terminal...), io.Discard)
	if err != nil || w.terminalErr != nil || !slices.Equal(w.terminal, terminal) || w.path != "/test" {
		t.Fatalf("override: %+v %v", w, err)
	}
	w, err = parseWatch(nil, io.Discard)
	if err != nil || w.terminalErr == nil {
		t.Fatalf("invalid terminal: %+v %v", w, err)
	}
}

func watchEvent(ip string) client.EventLine {
	return client.EventLine{Event: api.Event{Program: "curl", Protocol: "tcp", Port: 443, Addr: ip, Verdict: "allow-monitor"}}
}

func testWatcher(t *testing.T, log io.Writer) *watcher {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	w, err := parseWatch(nil, log)
	if err != nil {
		t.Fatal(err)
	}
	w.send = func(uint64, api.Request) {}
	return w
}

func watchReady(w *watcher, rules ...api.RuleView) {
	w.receive(client.Answered{Token: w.token, Reply: &api.Reply{Rules: rules}})
	w.receive(client.Answered{Token: w.token + 1, Reply: &api.Reply{}})
}

func TestWatchNoTerminal(t *testing.T) {
	var log bytes.Buffer
	w := testWatcher(t, &log)
	w.receive(client.Up{PeerKnown: true})
	watchReady(w)
	for _, ip := range []string{"1.1.1.1", "8.8.8.8"} {
		w.receive(watchEvent(ip))
		w.next(t.Context())
	}
	if bytes.Count(log.Bytes(), []byte("\n")) != 1 || w.queue.Stats().Waiting != 2 {
		t.Fatalf("%v %q", w.queue.Stats(), log.String())
	}
}

func TestWatchQueue(t *testing.T) {
	w := testWatcher(t, io.Discard)
	w.terminal = []string{"/bin/true"}
	a, b, c := watchEvent("1.1.1.1"), watchEvent("8.8.8.8"), watchEvent("9.9.9.9")
	w.receive(client.Up{PeerKnown: true})
	watchReady(w)
	for _, e := range []client.EventLine{a, b, c, a} {
		w.receive(e)
		w.next(t.Context())
	}
	open, _ := w.queue.Open()
	if w.queue.Stats().Waiting != 2 || open.Event.Addr != a.Event.Addr {
		t.Fatal(w.queue.Stats(), open)
	}
	<-w.exit
	w.finish(3)
	w.receive(a)
	if w.queue.Stats().Waiting != 2 {
		t.Fatal("later did not snooze")
	}
	w.receive(client.StateLine{State: api.State{RulesChanged: true}})
	w.next(t.Context())
	if w.exit != nil {
		t.Fatal("started before rules refresh")
	}
	watchReady(w, api.RuleView{Program: "curl", Protocol: "tcp", Port: 443, To: "8.8.8.8/32", Verdict: "deny"})
	w.receive(b) // a stale event after the covered refresh
	if w.queue.Stats().Waiting != 1 {
		t.Fatal("covered question still queued")
	}
	watchReconnect(t, w, c)
}

func watchReconnect(t *testing.T, w *watcher, c client.EventLine) {
	t.Helper()
	w.receive(client.Down{})
	w.next(t.Context())
	if w.exit != nil {
		t.Fatal("started while disconnected")
	}
	w.receive(client.Up{PeerKnown: true})
	watchReady(w)
	w.next(t.Context())
	open, _ := w.queue.Open()
	if open.Event.Addr != c.Event.Addr {
		t.Fatal(open)
	}
	w.finish(<-w.exit)
}

func TestWatchSettlement(t *testing.T) {
	for _, code := range []int{0, 3} {
		q, _ := ask.From(watchEvent("9.9.9.9").Event, ask.All)
		now := time.Now()
		w := testWatcher(t, io.Discard)
		w.queue, _, _ = ask.NewQueue(time.Minute).Offer(q, now).Next()
		w.finish(code)
		if got := w.queue.Offer(q, time.Now()).Stats().Waiting; got != 0 {
			t.Fatalf("code %d waiting %d", code, got)
		}
	}
}

func TestWatchLiveReconnect(t *testing.T) {
	log := new(memLog)
	w := testWatcher(t, log)
	s := clienttest.Start(t, clienttest.Options{NoRules: true})
	w.path = s.Path()
	dir := t.TempDir()
	script := filepath.Join(dir, "stub")
	out := filepath.Join(dir, "questions")
	t.Setenv("QUESTIONS", out)
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"$@\" >> \"$QUESTIONS\"\nexit 3\n"), 0700); err != nil {
		t.Fatal(err)
	}
	w.terminal = []string{script, "-e"}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- w.run(ctx, func(net.Conn) (uint32, bool) { return 0, true }) }()
	defer func() { cancel(); <-done }()
	for i, ip := range []string{"1.1.1.1", "8.8.8.8"} {
		if i > 0 {
			if err := s.Restart(); err != nil {
				t.Fatal(err)
			}
		}
		waitFor(t, "subscribe", 6*time.Second, func() bool { return strings.Count(log.String(), "daemon: up") == i+1 })
		event := watchEvent(ip).Event
		s.Emit(event)
		q, _ := ask.From(event, ask.All)
		want := "-e snitch ask -key " + questionKey(q.Key) + " -api " + s.Path() + "\n"
		waitFor(t, "question after subscription", 5*time.Second, func() bool {
			b, _ := os.ReadFile(out)
			return strings.Contains(string(b), want)
		})
	}
}

func TestWatchChildFailure(t *testing.T) {
	var log bytes.Buffer
	w := testWatcher(t, &log)
	w.terminal = []string{"/bin/false"}
	w.receive(client.Up{PeerKnown: true})
	watchReady(w)
	w.receive(watchEvent("9.9.9.9"))
	for range 2 {
		w.next(t.Context())
		if w.exit == nil {
			t.Fatal("lost question after failure")
		}
		w.finish(<-w.exit)
		if w.retry == nil {
			t.Fatal("retrying a failed terminal immediately")
		}
		w.retry = nil
	}
	if bytes.Count(log.Bytes(), []byte("\n")) != 1 {
		t.Fatal(log.String())
	}
}

func TestWatchNoPeer(t *testing.T) {
	w := testWatcher(t, io.Discard)
	w.receive(client.Up{})
	if w.up || w.pending != 0 {
		t.Fatal("unverified peer")
	}
}

func TestWatchRefreshCoalesces(t *testing.T) {
	w := testWatcher(t, io.Discard)
	w.receive(client.Up{PeerKnown: true})
	for range 4 {
		w.receive(client.StateLine{State: api.State{RulesChanged: true}})
	}
	if w.token != 2 || w.pending != 2 {
		t.Fatal("parallel reads")
	}
	old := w.token
	watchReady(w)
	if w.pending != 2 || w.token == old {
		t.Fatal("skipped dirty refresh")
	}
	w.receive(client.Answered{Token: old, Err: "lost"})
	if w.pending != 2 || w.failed {
		t.Fatal("accepted late reply")
	}
	w.receive(client.Answered{Token: w.token, Err: "lost"})
	w.receive(client.Answered{Token: w.token + 1, Reply: &api.Reply{}})
	if w.ready() {
		t.Fatal("partial read")
	}
	w.receive(client.Facts{})
	watchReady(w)
	if !w.ready() {
		t.Fatal("not recovered")
	}
}

func TestWatchDroppedRefreshesCoverage(t *testing.T) {
	w := testWatcher(t, io.Discard)
	w.receive(client.Up{PeerKnown: true})
	watchReady(w)
	w.receive(client.Dropped{Count: 1})
	if w.pending != 2 {
		t.Fatal("missing rule refresh after dropped state")
	}
}
