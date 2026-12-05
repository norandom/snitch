// discard_test.go: the closing, timing out, discarding and pausing rules of 3.4, and the open
// note a rules reload closes (desktop-split 3.6), as message scripts with a fake time, through
// sc.do (questions_test.go), so every send of these scripts is counted by TestMain as well (only
// rule.add, 6.12, 8.1). None of these paths may send at all; the one send here is an operator's
// Allow pressed before a reload.
package tray

import (
	"reflect"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/client"
)

// mon is an allowed-in-monitor connection to an address without name.
func mon(addr string) client.EventLine {
	e := to(addr)
	e.Event.Verdict = "allow-monitor"
	return e
}

// quiet asserts that the last step sent nothing and retracted exactly the given note ids.
func (s *sc) quiet(what string, retracted ...uint32) {
	s.t.Helper()
	var got []uint32
	for _, r := range s.retracts {
		got = append(got, r.NoteID)
	}
	if len(s.sends) != 0 || !reflect.DeepEqual(got, retracted) {
		s.t.Fatalf("%s: sends %+v retracts %v, want retracts %v", what, s.sends, got, retracted)
	}
}

// waiting asserts the number of waiting questions.
func (s *sc) waiting(what string, n int) {
	s.t.Helper()
	if w := s.m.queue.Stats().Waiting; w != n {
		s.t.Fatalf("%s: %d waiting, want %d", what, w, n)
	}
}

// 5.7, 6.10: open for 59 s nothing happens; at 61 s the tray retracts it, writes nothing,
// snoozes it (left unanswered) and posts the next waiting one.
func TestTimeoutAfterSixtySeconds(t *testing.T) {
	s := script(t, true, writerCaps)
	s.shown(to("1.1.1.1"), 5)
	s.do(to("2.2.2.2"))
	start := s.at
	s.at = start.Add(59 * time.Second)
	if s.do(Tick{}).quiet("59 s"); s.m.openNote != 5 || len(s.posts) != 0 {
		t.Fatalf("59 s: openNote %d posts %+v", s.m.openNote, s.posts)
	}
	s.at = start.Add(61 * time.Second)
	s.do(Tick{}).quiet("61 s", 5)
	has(t, s.question().Body, "2.2.2.2")
	if s.m.openNote != 0 {
		t.Fatalf("61 s: openNote %d", s.m.openNote)
	}
	s.do(to("1.1.1.1")).waiting("timed out key offered again", 0)
}

// 5.4, 6.10: Closed for the open note settles it unanswered (snoozed), writes nothing and
// posts the next; Closed for a foreign id changes nothing.
func TestClosedOpenAndForeign(t *testing.T) {
	s := script(t, true, writerCaps)
	s.shown(to("1.1.1.1"), 5)
	s.do(to("2.2.2.2"))
	before := s.m
	if s.do(Closed{NoteID: 99}).quiet("foreign"); len(s.posts) != 0 || !reflect.DeepEqual(before, s.m) {
		t.Fatalf("foreign Closed changed the model or posted %+v", s.posts)
	}
	s.do(Closed{NoteID: 5}).quiet("closed") // the server closed it: nothing to retract
	has(t, s.question().Body, "2.2.2.2")
	if s.m.openNote != 0 {
		t.Fatalf("closed: openNote %d", s.m.openNote)
	}
	s.do(to("1.1.1.1")).waiting("closed key offered again", 0)
}

// reloaded is the daemon's state line after a rules reload, in the mode running() reports.
var reloaded = client.StateLine{State: api.State{Type: "state", Mode: "monitor", RulesChanged: true, Reason: "rules reloaded"}}

// desktop-split 3.6, 5.8: a rules reload flushes all three waiting questions and closes the open note; it
// writes nothing and snoozes none of the four. The closure the service reports back and a press
// on the closed note are ignored, also once a later question holds the open slot.
func TestFlushRulesChanged(t *testing.T) {
	s := script(t, true, writerCaps)
	s.shown(to("1.1.1.1"), 5)
	s.do(to("2.2.2.2")).do(to("3.3.3.3")).do(to("4.4.4.4")).waiting("three", 3)
	s.do(reloaded).quiet("rules reloaded", 5)
	if _, open := s.m.queue.Open(); open || s.m.openNote != 0 || len(s.posts) != 0 {
		t.Fatalf("rules reloaded: question open %v, openNote %d, posts %+v", open, s.m.openNote, s.posts)
	}
	s.waiting("rules reloaded", 0)
	before := s.m
	s.do(Closed{NoteID: 5}).quiet("closure reported back")
	s.do(Pressed{NoteID: 5, Action: "allow"}).quiet("press on the closed note")
	if len(s.posts) != 0 || !reflect.DeepEqual(before, s.m) {
		t.Fatalf("closed note: the model changed or posts %+v", s.posts)
	}
	has(t, s.do(to("1.1.1.1")).question().Body, "1.1.1.1") // the closed question is not snoozed
	s.do(posted{Token: s.m.askToken, NoteID: 6})
	s.do(to("2.2.2.2")).waiting("flushed key offered again", 1)
	s.do(Closed{NoteID: 5}).quiet("stale closure")
	s.do(Pressed{NoteID: 5, Action: "block"}).quiet("stale press")
	if _, open := s.m.queue.Open(); !open || s.m.openNote != 6 {
		t.Fatalf("stale id: the later question lost its slot (open %v, openNote %d)", open, s.m.openNote)
	}
}

// desktop-split 3.6, 6.11: an answer that came before the reload is written once and its key
// stays snoozed; a reload later than the hold's 5 s closes the question opened when the hold
// ended, and late presses on either note write nothing.
func TestRulesChangedAfterAnswer(t *testing.T) {
	s := script(t, true, writerCaps)
	s.shown(to("1.1.1.1"), 5)
	s.do(to("2.2.2.2")).do(Pressed{NoteID: 5, Action: "allow"})
	if len(s.sends) != 1 || len(s.retracts) != 1 || s.retracts[0].NoteID != 5 {
		t.Fatalf("answer: sends %+v retracts %+v", s.sends, s.retracts)
	}
	s.at = s.at.Add(holdTime)
	has(t, s.do(Tick{}).question().Body, "2.2.2.2")
	s.do(posted{Token: s.m.askToken, NoteID: 6})
	s.do(reloaded).quiet("reload after the answer", 6)
	s.do(Pressed{NoteID: 5, Action: "allow"}).quiet("second press on the answered note")
	s.do(Pressed{NoteID: 6, Action: "block"}).quiet("press on the note the reload closed")
	s.do(Closed{NoteID: 6}).quiet("closure reported back")
	if s.do(to("1.1.1.1")).quiet("answered key"); len(s.posts) != 0 {
		t.Fatalf("the answered key asked again within its snooze: %+v", s.posts)
	}
	has(t, s.do(to("2.2.2.2")).question().Body, "2.2.2.2")
}

// desktop-split 3.6: with no note open a reload retracts and posts nothing, and a second one in a row changes
// nothing. A question still being posted stands (the loop hands the post's outcome back before
// the next message, run.go, so the running tray never meets this). The view is the same with
// and without a question closed.
func TestRulesChangedNothingOpen(t *testing.T) {
	s := script(t, true, writerCaps)
	s.do(reloaded).quiet("reload, nothing open")
	before := s.m
	if s.do(reloaded).quiet("second reload"); len(s.posts) != 0 || !reflect.DeepEqual(before, s.m) {
		t.Fatalf("second reload: the model changed or posts %+v", s.posts)
	}
	s.do(to("1.1.1.1"))
	tok := s.m.askToken
	s.do(reloaded).quiet("reload while posting")
	if s.do(posted{Token: tok, NoteID: 7}).quiet("posted after the reload"); s.m.openNote != 7 {
		t.Fatalf("posted after the reload: openNote %d", s.m.openNote)
	}
	view := Render(s.m, s.at)
	s.do(reloaded).quiet("reload with a note open", 7)
	if got := Render(s.m, s.at); !reflect.DeepEqual(view, got) {
		t.Fatalf("closing the note changed the view:\n%+v\nwant\n%+v", got, view)
	}
}

// 5.8: monitor to enforce flushes the waiting allow-monitor question, keeps the deny-default
// one, retracts the open allow-monitor question without snoozing it and posts the fitting one.
func TestFlushModeChange(t *testing.T) {
	s := script(t, true, writerCaps)
	s.shown(mon("1.1.1.1"), 5)
	s.do(mon("2.2.2.2")).do(to("3.3.3.3")).waiting("two", 2)
	s.do(client.StateLine{State: api.State{Type: "state", Mode: "enforce", Trial: deadline, Reason: "trial"}})
	s.quiet("mode change", 5)
	if len(s.posts) != 2 || s.posts[0].Note.Actions != nil || s.posts[1].Token != s.m.askToken {
		t.Fatalf("mode change: want the trial notice, then the question: %+v", s.posts)
	}
	has(t, s.posts[1].Note.Body, "3.3.3.3")
	s.waiting("mode change", 0)
	s.do(mon("1.1.1.1")).do(mon("2.2.2.2")).waiting("discarded keys offered again", 2)
}

// 5.8: a mode change first seen in facts (a reconnect) flushes the same way.
func TestFlushModeChangeInFacts(t *testing.T) {
	s := script(t, true, writerCaps)
	s.shown(mon("1.1.1.1"), 5)
	st := running()
	st.Mode, st.Trial = "enforce", deadline
	s.do(client.Facts{Status: st})
	if s.m.openNote != 0 || len(s.retracts) != 1 || s.retracts[0].NoteID != 5 {
		t.Fatalf("facts mode change: openNote %d retracts %+v", s.m.openNote, s.retracts)
	}
}

// 5.8: down retracts the open question and flushes the waiting ones, none snoozed.
func TestFlushDown(t *testing.T) {
	s := script(t, true, writerCaps)
	s.shown(to("1.1.1.1"), 5)
	s.do(to("2.2.2.2"))
	s.do(client.Down{Reason: client.NotRunning}).quiet("down", 5)
	if s.waiting("down", 0); s.m.openNote != 0 || len(s.posts) != 0 {
		t.Fatalf("down: openNote %d posts %+v", s.m.openNote, s.posts)
	}
	s.do(client.Up{}).do(client.Facts{Status: running()})
	has(t, s.do(to("1.1.1.1")).question().Body, "1.1.1.1")
}

// 8.6: the notification service going away drops the open question (nothing to retract on a
// service that is gone) and the waiting ones; none is snoozed.
func TestFlushServiceGone(t *testing.T) {
	s := script(t, true, writerCaps)
	s.shown(to("1.1.1.1"), 5)
	s.do(to("2.2.2.2"))
	if s.do(Capabilities{}).quiet("service gone"); s.m.openNote != 0 || len(s.posts) != 0 {
		t.Fatalf("service gone: openNote %d posts %+v", s.m.openNote, s.posts)
	}
	s.waiting("service gone", 0)
	s.live = map[uint32]bool{} // the service took its notes with it
	has(t, s.do(writerCaps).do(to("1.1.1.1")).question().Body, "1.1.1.1")
}

// 3.4, 5.10: a pause click checks the row, retracts the open question, flushes the waiting
// ones and ignores events; a second click unchecks it and questions ask again, unsnoozed.
func TestPauseToggle(t *testing.T) {
	s := script(t, true, writerCaps)
	s.shown(to("1.1.1.1"), 5)
	s.do(to("2.2.2.2"))
	s.do(MenuClick{Row: RowPause}).quiet("pause", 5)
	if s.waiting("pause", 0); !row(t, Render(s.m, s.at).Menu, RowPause).Checked || s.m.openNote != 0 {
		t.Fatal("pause: row not checked or question still open")
	}
	if s.do(to("3.3.3.3")).quiet("paused event"); len(s.posts) != 0 {
		t.Fatalf("paused: asked %+v", s.posts)
	}
	s.waiting("paused event", 0)
	if s.do(MenuClick{Row: RowPause}).quiet("resume"); row(t, Render(s.m, s.at).Menu, RowPause).Checked || len(s.posts) != 0 {
		t.Fatalf("resume: row checked or posts %+v", s.posts)
	}
	has(t, s.do(to("1.1.1.1")).question().Body, "1.1.1.1")
}

// 5.10: a question whose note is still being posted when the pause comes is retracted as soon
// as its id is known.
func TestPauseInFlight(t *testing.T) {
	s := script(t, true, writerCaps)
	s.do(to("1.1.1.1"))
	tok := s.m.askToken
	s.do(MenuClick{Row: RowPause}).quiet("pause in flight")
	s.do(posted{Token: tok, NoteID: 7}).quiet("posted while paused", 7)
	if s.m.openNote != 0 || s.m.askToken != 0 {
		t.Fatalf("posted while paused: openNote %d askToken %d", s.m.openNote, s.m.askToken)
	}
	if _, open := s.m.queue.Open(); open {
		t.Fatal("posted while paused: question still open")
	}
}
