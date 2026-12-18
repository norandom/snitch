package main

import (
	"context"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/client"
	"github.com/norandom/snitch/internal/client/clienttest"
	"github.com/norandom/snitch/internal/popup"
)

func TestAskEmptyAndDown(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s := clienttest.Start(t, clienttest.Options{})
	if code, out, _ := run("ask", "-api", s.Path()); code != 0 || out != "Nothing pending.\n" {
		t.Fatalf("empty: %d %q", code, out)
	}
	s.Stop()
	if code, _, _ := run("ask", "-api", s.Path()); code != 1 {
		t.Fatalf("down: %d", code)
	}
	if code, _, _ := run("ask", "-key", "!"); code != 2 {
		t.Fatalf("key: %d", code)
	}
}

func TestAskTerminal(t *testing.T) {
	for _, tc := range []struct {
		name, key string
		code      int
	}{
		{"block", "x", 0}, {"temporary", "X", 0}, {"later", "\x1b", 3}, {"elsewhere", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, q := askFixture(t)
			master, slave := openTestPTY(t)
			log := pumpPTY(master)
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			f := askFlags{path: s.Path()}
			if tc.name == "temporary" {
				var err error
				f, err = parseAskFlags([]string{"-key", questionKey(q.Key), "-api", s.Path()})
				if err != nil {
					t.Fatal(err)
				}
			}
			f.peer = func(net.Conn) (uint32, bool) { return 0, true }
			done := make(chan int, 1)
			go func() { done <- startAsk(ctx, f, api.Writer, 15*time.Minute, slave, slave, log) }()
			waitPTYText(t, log, q.Event.Addr)
			answerAsk(t, ctx, s, log, master, tc.key)
			if code := <-done; code != tc.code {
				t.Fatalf("exit %d: %s", code, log.String())
			}
			edits := s.Edits()
			if tc.code == 3 {
				if len(edits) != 0 {
					t.Fatal(edits)
				}
				return
			}
			if len(edits) != 1 || edits[0].Verdict != "deny" || (edits[0].TTL != "") != (tc.key == "X") {
				t.Fatalf("edits %+v", edits)
			}
		})
	}
}

func answerAsk(t *testing.T, ctx context.Context, s *clienttest.StandIn, log *memLog, master *os.File, key string) {
	t.Helper()
	if key == "" {
		d := apiLive
		d.peer = func(net.Conn) (uint32, bool) { return 0, true }
		if code := runAPIWith(ctx, d, []string{"-api", s.Path()}, strings.NewReader(`{"type":"rule.add","program":"curl","to":"9.9.9.9/32","proto":"tcp","port":443,"verdict":"deny"}`+"\n"), io.Discard, log); code != 0 {
			t.Fatal(log.String())
		}
	} else {
		time.Sleep(700 * time.Millisecond)
		if _, err := master.WriteString(key); err != nil {
			t.Fatal(err)
		}
	}

}

func askFixture(t *testing.T) (*clienttest.StandIn, ask.Question) {
	s := clienttest.Start(t, clienttest.Options{Operator: uint32(os.Getuid()), Version: "v1.4.0"})
	e := api.Event{Program: "curl", Path: "/usr/bin/curl", Addr: "9.9.9.9", Protocol: "tcp", Port: 443, Verdict: "allow-monitor"}
	s.Emit(e)
	s.FlushSummary()
	q, _ := ask.From(e, ask.All)
	return s, q
}

func TestAskRefreshAndGuard(t *testing.T) {
	var sent []api.Request
	a := askSession{send: func(_ uint64, r api.Request) { sent = append(sent, r) }}
	_, q := askFixture(t)
	m := popup.New(q, api.Entry{}, api.Writer, api.Status{}, time.Now().Add(-time.Hour), time.Minute)
	a.model = &m
	a.Render()
	a.Press("x")
	if len(sent) != 0 {
		t.Fatal("guard expired before first render")
	}
	a.Receive(client.Dropped{Count: 1})
	a.Receive(client.StateLine{State: api.State{RulesChanged: true}})
	if len(sent) != 2 {
		t.Fatal(sent)
	}
	for _, token := range []uint64{askRules, askPrograms} {
		a.Receive(client.Answered{Token: token, Reply: &api.Reply{}})
	}
	if len(sent) != 4 || !a.refreshing {
		t.Fatal("lost refresh")
	}
	a.Receive(client.Answered{Token: askWrite, Err: "operator required", Role: true})
	if strings.Contains(a.Render(), "[x]") {
		t.Fatal("still offering answers")
	}
}
