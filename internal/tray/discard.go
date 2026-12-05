// discard.go: how questions end without an answer (5.7, 5.8, 5.10, 6.10, 8.6). Closed for the
// open note and the tray's own 60 s timeout settle it unanswered, which snoozes it (5.4). A
// question whose reason is gone is discarded: a rules reload flushes every waiting one
// (research "a waiting question is discarded on any rules reload") and retracts the open one,
// which the new rules may have decided (desktop-split 3.6: an answer given in another front end
// reaches this tray as that reload); a mode change flushes the waiting ones whose wording
// (Blocked) no longer fits and retracts an open one that no longer fits; the daemon's loss, the
// pause and the loss of the notification service flush all and retract the open one. After
// every settle the next waiting question is posted.
//
// Choices recorded here:
//   - A question the tray retracts (rules reload, mode, down, pause, service gone) settles
//     Failed, not Unanswered: the operator never declined it, so it is not snoozed and asks
//     again when the connection happens again. Only the user's or the server's Closed, the
//     timeout and an answer (questions.go) snooze.
//   - A question whose note is still being posted (askToken, no note id yet) cannot be
//     retracted; it is judged again when its posted arrives, by the conditions that last
//     (pause, service, daemon loss). A mode change or a rules reload during that bus call leaves
//     it standing: the window is one bus call (the loop hands the post's outcome back before its
//     next message, run.go), and an answer then writes a rule the reload may have made redundant.
//   - A retracted note's id is forgotten at once (openNote 0), so its Closed reported back by the
//     server and a press on it that crossed the retract match no open question: they write
//     nothing and settle nothing. A press handled before the reload was an answer and is written
//     once (questions.go); the reload then finds that question already settled.
//   - A daemon lost after facts were known counts as gone until the next session's first
//     Facts, so a question posted in between is retracted on its posted and not snoozed.
//   - Without a notification service nothing is retracted: its notes went with it, and a
//     retract could hit an unrelated note of a restarted server with the same id.
//
// Fail-safe implications: nothing here sends a request; discarding only drops questions, so a
// discard can never write a rule (6.10, 6.12).
package tray

import (
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/client"
)

// live reports whether questions can stand at all: not paused, a notification service, and
// the daemon not lost.
func live(m Model) bool {
	return !m.paused && m.canNotify && !(m.gone && m.facts != nil)
}

// mode is the daemon's last known mode, "" before any facts.
func mode(m Model) string {
	if m.facts == nil {
		return ""
	}
	return m.facts.Mode
}

// standing is the keep rule after a change: live, and after a mode change only the questions
// whose wording fits it (deny-default in enforce, allow-monitor in monitor).
func standing(m Model, modeChanged bool) func(ask.Question) bool {
	return func(q ask.Question) bool {
		return live(m) && (!modeChanged || q.Blocked == (mode(m) == "enforce"))
	}
}

// discard flushes the waiting questions keep refuses, retracts the open note when keep
// refuses its question, and posts the next.
func discard(m Model, now time.Time, keep func(ask.Question) bool) (Model, []any) {
	if m.queue.Stats().Waiting > 0 {
		m.queue = m.queue.Flush(keep)
	}
	var fx []any
	if q, open := m.queue.Open(); open && m.openNote != 0 && !keep(q) {
		if m.canNotify {
			fx = append(fx, retract{NoteID: m.openNote})
		}
		m = settle(m, ask.Failed, now)
	}
	m, next := askAgain(m)
	return m, append(fx, next...)
}

// settle ends the open, shown question with an outcome.
func settle(m Model, o ask.Outcome, now time.Time) Model {
	m.queue = m.queue.Settle(o, now)
	m.openNote, m.openSince, m.openActs = 0, time.Time{}, false
	return m
}

// askAgain posts the next waiting question unless one is being posted; askNext itself does
// nothing while one is open or none waits.
func askAgain(m Model) (Model, []any) {
	if m.askToken != 0 {
		return m, nil
	}
	return askNext(m)
}

// unhold ends the hold after an answer and posts the next waiting question.
func unhold(m Model) (Model, []any) {
	if m.heldSince.IsZero() {
		return m, nil
	}
	m.heldSince = time.Time{}
	return askAgain(m)
}

// tick is the gone notice's tick, the bound of the hold after an answer, and the open
// question's 60 s timeout (5.7, 6.10).
func tick(m Model, now time.Time) (Model, []any) {
	m, fx := goneTick(m, now)
	if !m.heldSince.IsZero() && now.Sub(m.heldSince) >= holdTime {
		var next []any
		m, next = unhold(m)
		fx = append(fx, next...)
	}
	if m.openNote == 0 || now.Sub(m.openSince) < questionTime {
		return m, fx
	}
	fx = append(fx, retract{NoteID: m.openNote})
	m, next := askAgain(settle(m, ask.Unanswered, now))
	return m, append(fx, next...)
}

// closedNote settles the open question unanswered when its note closed (6.10); any other id
// is a notice's or unknown.
func closedNote(m Model, id uint32, now time.Time) (Model, []any) {
	if id == 0 || id != m.openNote {
		return closed(m, id), nil
	}
	return askAgain(settle(m, ask.Unanswered, now))
}

// click toggles the pause (3.4, 5.10); pausing drops every question. Other rows are 3.5's.
func click(m Model, c MenuClick, now time.Time) (Model, []any) {
	if c.Row != RowPause {
		return m, nil
	}
	m.paused = !m.paused
	return discard(m, now, standing(m, false))
}

// afterPosted judges a question again once its note id is known (see the choices above).
func afterPosted(m Model, p posted, now time.Time) (Model, []any) {
	question := p.Token == m.askToken && m.askToken != 0
	m = postedID(m, p, now)
	if !question {
		return m, nil
	}
	return discard(m, now, standing(m, false))
}

// afterCaps drops the questions when the notification service went away (8.6).
func afterCaps(m Model, c Capabilities, now time.Time) (Model, []any) {
	m = capabilities(m, c)
	return discard(m, now, standing(m, false))
}

// afterDown drops the questions and the hold after an answer of a lost daemon (5.8).
func afterDown(m Model, d client.Down, now time.Time) (Model, []any) {
	m = down(m, d, now)
	m.heldSince = time.Time{} // the lost session's reload may never come
	return discard(m, now, standing(m, false))
}

// afterFacts drops what a mode change first seen in facts no longer fits.
func afterFacts(m Model, st api.Status, now time.Time) (Model, []any) {
	before := mode(m)
	m, fx := facts(m, st)
	m, more := discard(m, now, standing(m, mode(m) != before))
	return m, append(fx, more...)
}

// afterLine drops every waiting question, closes the open note and ends the hold after an
// answer on a rules reload (desktop-split 3.6), and otherwise drops what a mode change no
// longer fits.
func afterLine(m Model, s api.State, now time.Time) (Model, []any) {
	before := mode(m)
	m, fx := stateLine(m, s)
	keep := standing(m, mode(m) != before)
	if s.RulesChanged {
		keep, m.heldSince = keepNone, time.Time{}
	}
	m, more := discard(m, now, keep)
	return m, append(fx, more...)
}

// keepNone keeps no question: after a rules reload any of them may be decided by the new rules.
func keepNone(ask.Question) bool { return false }
