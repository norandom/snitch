// ask always reads the facts itself. The watcher supplies only a lookup key.
// A single client session binds version negotiation to the eventual write.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/client"
	"github.com/norandom/snitch/internal/jobs"
	"github.com/norandom/snitch/internal/popup"
	"github.com/norandom/snitch/internal/table"
	"github.com/norandom/snitch/internal/term"
)

func startAsk(ctx context.Context, f askFlags, role api.Role, ttl time.Duration, in io.Reader, out, stderr io.Writer) int {
	inbox := make(chan any, inboxSize)
	stop := make(chan struct{})
	c := newUIClient(f.path, inbox, stop, f.peer)
	a := &askSession{send: c.Send, ascii: f.ascii}
	show := func(ctx context.Context) error {
		defer close(stop)
		if err := a.load(ctx, inbox, f, role, ttl); err != nil {
			return err
		}
		if a.model == nil {
			if f.key != nil {
				return nil
			}
			if !isTerminal(in) || !isTerminal(out) {
				_, err := fmt.Fprintln(out, "Nothing pending.")
				return err
			}
		} else if !isTerminal(in) || !isTerminal(out) {
			return errors.New("stdin and stdout must be terminals")
		}
		return term.ShowQuestion(ctx, a, inbox, in, out)
	}
	err := jobs.Run(ctx, catchJobPanic(c.Once, func() {}), catchJobPanic(show, func() {}),
		jobs.OnSignal(func(os.Signal) error { return errSignal }, os.Interrupt, syscall.SIGTERM))
	return askEnd(a.code, stderr, err)
}

func askEnd(code int, stderr io.Writer, err error) int {
	if errors.Is(err, errSignal) {
		return 3
	}
	if err != nil {
		var jp jobPanic
		if errors.As(err, &jp) {
			return tuiEnd(stderr, err)
		}
		_, _ = fmt.Fprintln(stderr, "snitch ask:", err)
		return exitFail
	}
	return code
}

const (
	askRules uint64 = iota + 1
	askPrograms
	askSnapshot
	askWrite
)

type askSession struct {
	shown                                 bool
	refreshing, again                     bool
	ascii                                 bool
	trusted                               bool
	send                                  func(uint64, api.Request)
	rules                                 table.Rules
	status                                *api.Status
	entries                               []api.Entry
	haveRules, havePrograms, haveSnapshot bool
	model                                 *popup.Model
	code                                  int
	done                                  bool
	err                                   error
}

func (a *askSession) refresh() {
	if a.refreshing {
		a.again = true
		return
	}
	a.refreshing = true
	a.haveRules, a.havePrograms = false, false
	a.send(askRules, api.Request{Type: "rules"})
	a.send(askPrograms, api.Request{Type: "programs"})
}

func (a *askSession) snapshot() {
	a.haveSnapshot = false
	a.send(askSnapshot, api.Request{Type: "snapshot", Window: "15m"})
}

func (a *askSession) load(ctx context.Context, inbox <-chan any, f askFlags, role api.Role, ttl time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, 2*answerWait)
	defer cancel()
	for attempt := 0; attempt < 2; attempt++ {
		if err := a.awaitFacts(ctx, inbox); err != nil {
			return err
		}
		q, e, ok := a.selectQuestion(f.key)
		if ok {
			if !a.trusted {
				role = api.Reader
			}
			m := popup.New(q, e, role, *a.status, time.Now(), ttl)
			if role == api.Reader {
				m.Operator(client.OperatorName(os.Stat, os.ReadFile, defaultOperator))
			}
			a.model = &m
			return nil
		}
		if f.key == nil || attempt != 0 {
			return nil
		}
		if err := a.waitSnapshot(ctx, inbox); err != nil {
			return err
		}
		a.snapshot()
	}
	return nil
}

func (a *askSession) Receive(msg any) {
	switch v := msg.(type) {
	case client.Up:
		a.trusted = v.PeerKnown && v.PeerUID == 0
		a.refresh()
		a.snapshot()
	case client.Facts:
		a.status = &v.Status
		a.rules.Overlay = v.Status.Rules.Overlay
	case client.Dropped:
		a.refresh()
	case client.StateLine:
		if v.State.RulesChanged {
			a.refresh()
		}
	case client.Answered:
		a.reply(v)
	}
}

func (a *askSession) Render() string {
	if a.model == nil {
		return "Nothing pending. Press any key to close."
	}
	if !a.shown {
		a.model.Shown(time.Now())
		a.shown = true
	}
	view := a.model.Render()
	if a.ascii {
		return strings.Map(func(r rune) rune {
			if r > 127 {
				return '?'
			}
			return r
		}, view)
	}
	return view
}

func (a *askSession) Press(key string) {
	if a.model == nil {
		a.done = true
		return
	}
	if key == "ctrl+c" {
		key = "esc"
	}
	if !a.shown || (a.refreshing && key != "esc") {
		return
	}
	if req, ok := a.model.Key(key, time.Now()); ok {
		a.send(askWrite, req)
	}
}

func (a *askSession) Finished() bool {
	if !a.done && a.model != nil {
		a.code, a.done = a.model.Done()
	}
	return a.done
}

func (a *askSession) waitSnapshot(ctx context.Context, inbox <-chan any) error {
	// The event can precede the daemon's next two-second snapshot publication.
	timer := time.NewTimer(2200 * time.Millisecond)
wait:
	for {
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case msg := <-inbox:
			a.Receive(msg)
			if a.err != nil {
				timer.Stop()
				return a.err
			}
		case <-timer.C:
			break wait
		}
	}
	return nil
}

func (a *askSession) reply(v client.Answered) {
	if v.Token == askWrite {
		if v.Err != "" {
			if v.Role {
				a.model.Reader()
			}
			a.model.Refused(v.Err)
		} else {
			a.model.Answered()
		}
		return
	}
	if v.Err != "" || v.Reply == nil {
		a.err = errors.New("cannot read question facts")
		a.code = 1
		a.done = true
		return
	}
	a.updateFacts(v)
}

func (a *askSession) updateFacts(v client.Answered) {
	switch v.Token {
	case askRules:
		a.rules.Views = v.Reply.Rules
		a.haveRules = true
	case askPrograms:
		a.rules.Programs = v.Reply.Programs
		a.havePrograms = true
	case askSnapshot:
		a.entries = v.Reply.Entries
		a.haveSnapshot = true
	}
	if !a.haveRules || !a.havePrograms {
		return
	}
	a.refreshing = false
	if a.again {
		a.again = false
		a.refresh()
		return
	}
	if a.model != nil {
		a.model.Rules(a.rules)
	}
}

func (a *askSession) awaitFacts(ctx context.Context, inbox <-chan any) error {
	for a.status == nil || !a.haveRules || !a.havePrograms || !a.haveSnapshot {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case msg := <-inbox:
			a.Receive(msg)
		}
		if a.err != nil {
			return a.err
		}
	}
	return nil
}

func (a *askSession) selectQuestion(key *ask.Key) (ask.Question, api.Entry, bool) {
	if key == nil {
		return popup.Oldest(a.entries, a.rules, ask.All)
	}
	return popup.Pending(a.entries, a.rules, ask.All, *key)
}
