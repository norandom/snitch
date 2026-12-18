// watch.go turns the daemon's event stream into one terminal question at a
// time. Only ask may submit a rule. Losing the daemon pauses presentation
// until the next session has refreshed the rules.
package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/client"
	"github.com/norandom/snitch/internal/jobs"
	"github.com/norandom/snitch/internal/popup"
	"github.com/norandom/snitch/internal/spawn"
	"github.com/norandom/snitch/internal/table"
)

type watcher struct {
	path          string
	terminal      []string
	terminalErr   error
	log           io.Writer
	logMu         sync.Mutex
	queue         ask.Queue
	exit          <-chan int
	retry         <-chan time.Time
	warned        bool
	send          func(uint64, api.Request)
	up            bool
	token         uint64
	pending       int
	dirty, failed bool
	rules         table.Rules
}

func (w *watcher) say(line string) {
	w.logMu.Lock()
	defer w.logMu.Unlock()
	_, _ = fmt.Fprintln(w.log, "snitch watch:", line)
}

func (w *watcher) run(ctx context.Context, peer func(net.Conn) (uint32, bool)) error {
	inbox := make(chan client.Msg, inboxSize)
	c := client.New(client.Config{Path: w.path, Dial: dialUnix, Peer: peer, Table: true,
		Sink: func(m client.Msg) {
			select {
			case inbox <- m:
			case <-ctx.Done():
			}
		},
		Log: w.say,
		Now: time.Now, Poll: pollEvery, Gap: statusGap, AnswerWait: answerWait, BackoffMin: backoffMin, BackoffMax: backoffMax})
	w.send = c.Send
	return jobs.Run(ctx, c.Job(), func(ctx context.Context) error {
		for {
			select {
			case <-ctx.Done():
				return nil
			case m := <-inbox:
				w.receive(m)
			case code := <-w.exit:
				w.finish(code)
			case <-w.retry:
				w.retry = nil
			}
			w.next(ctx)
		}
	})
}

func (w *watcher) receive(msg client.Msg) {
	switch m := msg.(type) {
	case client.Up:
		w.up = m.PeerKnown && m.PeerUID == 0
		if !w.up {
			w.say("daemon peer is not root")
			return
		}
		w.refresh()
	case client.Down:
		w.up, w.pending, w.dirty = false, 0, false
	default:
		if w.up {
			w.online(msg)
		}
	}
}

func (w *watcher) online(msg client.Msg) {
	switch m := msg.(type) {
	case client.Dropped:
		w.refresh()
	case client.StateLine:
		if m.State.RulesChanged {
			w.refresh()
		}
	case client.EventLine:
		w.offer(m.Event)
	case client.Answered:
		w.answer(m)
	case client.Facts:
		if w.failed && w.pending == 0 {
			w.refresh()
		}
	}
}

// Events may race a refresh. Queue them until the final pair of replies.
func (w *watcher) uncovered(q ask.Question) bool {
	return w.pending > 0 || w.failed || !popup.Covered(q, w.rules)
}

// Coalesce reloads, bounding the outstanding requests even under a burst
// of state lines. Each pair gets fresh tokens to ignore old-session replies.
func (w *watcher) refresh() {
	if w.pending > 0 {
		w.dirty = true
		return
	}
	w.token += 2
	w.pending, w.failed, w.dirty = 2, false, false
	w.send(w.token, api.Request{Type: "rules"})
	w.send(w.token+1, api.Request{Type: "programs"})
}

func (w *watcher) answer(a client.Answered) {
	if w.pending == 0 || (a.Token != w.token && a.Token != w.token+1) {
		return
	}
	w.pending--
	switch {
	case a.Err != "" || a.Reply == nil:
		w.failed = true
	case a.Token == w.token:
		w.rules.Views = a.Reply.Rules
	default:
		w.rules.Programs = a.Reply.Programs
	}
	if w.pending != 0 {
		return
	}
	if w.dirty {
		w.refresh()
		return
	}
	if !w.failed {
		w.queue = w.queue.Flush(w.uncovered)
	}
}

func (w *watcher) ready() bool {
	return w.up && w.pending == 0 && !w.failed && w.exit == nil && w.retry == nil
}

// Commit Next only after the terminal starts. Until then the question
// remains at the head of the queue. Retry slowly and log once per outage.
func (w *watcher) next(ctx context.Context) {
	if !w.ready() {
		return
	}
	next := w.queue
	// A failed terminal retains the open slot until a retry or coverage.
	q, ok := next.Open()
	if ok && !w.uncovered(q) {
		w.queue = next.Settle(ask.Answered, time.Now())
		ok = false
	}
	if !ok {
		next, q, ok = w.queue.Next()
	}
	if !ok {
		return
	}
	args := []string{"snitch", "ask", "-key", questionKey(q.Key)}
	if w.path != defaultAPI {
		args = append(args, "-api", w.path)
	}
	err := w.terminalErr
	if err == nil {
		w.exit, err = spawn.Terminal(ctx, w.terminal, args...)
	}
	if err != nil {
		w.pause(fmt.Sprintf("cannot open terminal: %q", err.Error()))
		return
	}
	w.queue = next
}

// Even a terminal which execs successfully may immediately exit with
// a failure (e.g. foot exits 230 when its display is unavailable).
func (w *watcher) pause(reason string) {
	if !w.warned {
		w.say(reason + ". Run snitch ask")
		w.warned = true
	}
	w.retry = time.After(backoffMax)
}

func (w *watcher) finish(code int) {
	w.exit = nil
	outcome := ask.Failed
	switch code {
	case 0:
		outcome = ask.Answered
	case 3:
		outcome = ask.Unanswered
	}
	if outcome == ask.Failed {
		w.pause(fmt.Sprintf("terminal question exited with code %d", code))
		return
	}
	w.warned = false
	w.queue = w.queue.Settle(outcome, time.Now())
}

func (w *watcher) offer(e api.Event) {
	if q, ok := ask.From(e, ask.All); ok && w.uncovered(q) {
		w.queue = w.queue.Offer(q, time.Now())
	}
}
