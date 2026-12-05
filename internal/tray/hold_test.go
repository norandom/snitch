// hold_test.go: the hold after an answer (desktop-split 3.6). An Allow or Block sends one rule.add,
// whose rules-changed line would close a question opened in between; so no question opens from
// the send until that line, an error reply, the daemon's loss or a tick 5 s on. Every script
// runs through sc.do (questions_test.go), so TestMain counts its sends (only rule.add).
package tray

import (
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/client"
)

// answeredHeld opens 1.1.1.1 as note 5, lets 2.2.2.2 wait, presses Allow and has 3.3.3.3
// arrive while held: one send and one retract, no question, both queued as behind an open one.
func answeredHeld(t *testing.T) (*sc, uint64) {
	t.Helper()
	s := script(t, true, writerCaps)
	s.shown(to("1.1.1.1"), 5)
	s.do(to("2.2.2.2")).do(Pressed{NoteID: 5, Action: "allow"})
	if len(s.sends) != 1 || len(s.retracts) != 1 || len(s.posts) != 0 {
		t.Fatalf("answer: sends %+v retracts %+v posts %+v, want one send and no question",
			s.sends, s.retracts, s.posts)
	}
	tok := s.sends[0].Token
	if s.do(to("3.3.3.3")).quiet("event while held"); len(s.posts) != 0 {
		t.Fatalf("event while held: asked %+v", s.posts)
	}
	s.waiting("held", 2)
	return s, tok
}

// The answer's reply and 4 s of ticks open nothing; its reload flushes the queue without a
// retract, and the next event asks at once while the answered key stays snoozed.
func TestHoldUntilReload(t *testing.T) {
	s, tok := answeredHeld(t)
	s.do(client.Answered{Token: tok, Text: "rule added: allow firefox to 1.1.1.1"})
	if len(s.posts) != 1 || s.posts[0].Note.Actions != nil {
		t.Fatalf("reply: want the outcome notice alone, got %+v", s.posts)
	}
	if s.do(to("4.4.4.4")).quiet("event after the reply"); len(s.posts) != 0 {
		t.Fatalf("event after the reply, before the reload: asked %+v", s.posts)
	}
	s.at = s.at.Add(4 * time.Second)
	if s.do(Tick{}).quiet("tick at 4 s"); len(s.posts) != 0 {
		t.Fatalf("tick at 4 s: posts %+v", s.posts)
	}
	if s.do(reloaded).quiet("the answer's reload"); len(s.posts) != 0 {
		t.Fatalf("the answer's reload: posts %+v", s.posts)
	}
	s.waiting("the answer's reload", 0)
	if s.do(to("1.1.1.1")).quiet("answered key"); len(s.posts) != 0 {
		t.Fatalf("the answered key asked within its snooze: %+v", s.posts)
	}
	has(t, s.do(to("2.2.2.2")).question().Body, "2.2.2.2")
}

// A refused rule shows its failure notice and then opens the next question: no reload comes.
func TestHoldEndsOnError(t *testing.T) {
	s, tok := answeredHeld(t)
	s.do(client.Answered{Token: tok, Err: "refused"})
	if len(s.posts) != 2 || s.posts[0].Note.Actions != nil || s.posts[1].Token != s.m.askToken {
		t.Fatalf("refusal: want the failure notice, then the question: %+v", s.posts)
	}
	has(t, s.posts[0].Note.Body, "refused")
	has(t, s.posts[1].Note.Body, "2.2.2.2")
}

// A lost line cannot keep the hold: the first tick 5 s after the send opens the next question.
func TestHoldEndsOnTick(t *testing.T) {
	s, _ := answeredHeld(t)
	start := s.at
	s.at = start.Add(5*time.Second - time.Millisecond)
	if s.do(Tick{}).quiet("tick before 5 s"); len(s.posts) != 0 {
		t.Fatalf("tick before 5 s: posts %+v", s.posts)
	}
	s.at = start.Add(5 * time.Second)
	has(t, s.do(Tick{}).question().Body, "2.2.2.2")
}

// The daemon's loss drops the queue and the hold; after the reconnect an event asks at once.
func TestHoldEndsOnDown(t *testing.T) {
	s, _ := answeredHeld(t)
	s.do(client.Down{Reason: client.NotRunning}).quiet("down")
	s.waiting("down", 0)
	s.do(client.Up{}).do(client.Facts{Status: running()})
	has(t, s.do(to("4.4.4.4")).question().Body, "4.4.4.4")
}

// A reload line before the reply ends the hold; the reply then only adds its notice and the
// question the next event opened stays open.
func TestHoldEndsOnReloadBeforeReply(t *testing.T) {
	s, tok := answeredHeld(t)
	s.do(reloaded).quiet("reload before the reply")
	s.shown(to("4.4.4.4"), 6)
	s.do(client.Answered{Token: tok, Text: "rule added: allow firefox to 1.1.1.1"}).quiet("late reply")
	if len(s.posts) != 1 || s.posts[0].Note.Actions != nil || s.m.openNote != 6 {
		t.Fatalf("late reply: posts %+v openNote %d", s.posts, s.m.openNote)
	}
}

// Without a send nothing is held: a dismissed question and a reader's ignored press leave the
// next one to open at once (the timeout's case is TestTimeoutAfterSixtySeconds).
func TestNoHoldWithoutSend(t *testing.T) {
	s := script(t, true, writerCaps)
	s.shown(to("1.1.1.1"), 5)
	s.do(to("2.2.2.2")).do(Closed{NoteID: 5})
	has(t, s.question().Body, "2.2.2.2")
	r := script(t, false, writerCaps)
	r.shown(to("1.1.1.1"), 5)
	r.do(Pressed{NoteID: 5, Action: "allow"}).quiet("reader's press")
	has(t, r.do(Closed{NoteID: 5}).do(to("2.2.2.2")).question().Body, "2.2.2.2")
}

// A state line that only changes the mode keeps the hold: its notice is posted, no question.
func TestHoldKeptOnModeChange(t *testing.T) {
	s, _ := answeredHeld(t)
	s.do(client.StateLine{State: api.State{Type: "state", Mode: "enforce", Trial: deadline, Reason: "trial"}})
	if len(s.posts) != 1 || s.posts[0].Note.Actions != nil {
		t.Fatalf("mode change while held: want the trial notice alone, got %+v", s.posts)
	}
}
