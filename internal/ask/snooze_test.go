// snooze_test.go: the queue's snooze period as a parameter (requirement 4.5): the zero Queue,
// which the tray uses, snoozes for 10 minutes; NewQueue's period replaces it for a question
// settled answered or unanswered, and Failed still does not snooze; a period that is not positive is refused by contract.
package ask

import (
	"testing"
	"time"

	"github.com/norandom/snitch/internal/contract"
	"github.com/norandom/snitch/internal/contract/contracttest"
)

// settledAt opens and settles qn(0) on q at t0 and reports whether an offer of the same key at
// each instant waits (true) or is still snoozed (false).
func settledAt(t *testing.T, q Queue, o Outcome, at ...time.Duration) []bool {
	t.Helper()
	q, _ = next(t, q.Offer(qn(0), t0))
	q = q.Settle(o, t0)
	out := make([]bool, len(at))
	for i, d := range at {
		out[i] = q.Offer(qn(0), t0.Add(d)).Stats().Waiting == 1
	}
	return out
}

// The tray's queue is the zero value: its snooze stays 10 minutes, not one second less.
func TestQueueDefaultSnoozeIsTenMinutes(t *testing.T) {
	if snooze != 10*time.Minute {
		t.Fatalf("default snooze %v, want 10m", snooze)
	}
	got := settledAt(t, Queue{}, Unanswered, 10*time.Minute-time.Second, 10*time.Minute)
	if got[0] || !got[1] {
		t.Fatalf("zero Queue: asks again at 9:59 %v, at 10:00 %v; want false, true", got[0], got[1])
	}
}

func TestQueueSnoozePeriodParameter(t *testing.T) {
	for _, period := range []time.Duration{time.Minute, 3 * time.Minute, 24 * time.Hour} {
		for _, o := range []Outcome{Answered, Unanswered} {
			got := settledAt(t, NewQueue(period), o, period-time.Second, period)
			if got[0] || !got[1] {
				t.Fatalf("period %v outcome %d: asks again before the period %v, at it %v", period, o, got[0], got[1])
			}
		}
		if got := settledAt(t, NewQueue(period), Failed, 0); !got[0] {
			t.Fatalf("period %v: Failed snoozed the key", period)
		}
	}
	// The period survives Offer, Flush and Forget.
	q := NewQueue(2*time.Minute).Offer(qn(5), t0).Flush(func(Question) bool { return true }).Forget(qn(9).Key)
	if got := settledAt(t, q.Flush(func(Question) bool { return false }), Answered, 2*time.Minute); !got[0] {
		t.Fatal("the period was lost by Offer, Flush or Forget")
	}
}

func TestQueueSnoozePeriodContract(t *testing.T) {
	contracttest.Panics(t, contract.Precondition, func() { NewQueue(0) })
	contracttest.Panics(t, contract.Precondition, func() { NewQueue(-time.Minute) })
}
