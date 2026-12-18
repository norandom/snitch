// Package popup models one terminal question. The caller supplies all time and I/O.
// Only a gated, explicit answer can produce a request, always through ask.RuleFor.
package popup

import (
	"fmt"
	"strings"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/clean"
	"github.com/norandom/snitch/internal/table"
)

// Model owns a single displayed question and at most one outstanding write.
type Model struct {
	q                    ask.Question
	entry                api.Entry
	writer, allow, timed bool
	opens                time.Time
	temporary            time.Duration
	operator, notice     string
	busy, done           bool
	code                 int
}

// New starts the accidental-key guard when the question first appears.
func New(q ask.Question, e api.Entry, role api.Role, st api.Status, now time.Time, temporary time.Duration) Model {
	_, err := api.ParseTTL(temporary.String())
	return Model{q: q, entry: e, writer: role == api.Writer, allow: st.WriteGate, timed: api.AcceptsTTL(st.Version) && err == nil,
		opens: now.Add(600 * time.Millisecond), temporary: temporary, operator: "the operator"}
}

// Shown starts the key guard at first render, after terminal setup.
func (m *Model) Shown(now time.Time) { m.opens = now.Add(600 * time.Millisecond) }

// Reader hides the answer keys when the daemon rejects the guessed role.
func (m *Model) Reader() { m.writer = false }

// Operator supplies the display name for a reader.
func (m *Model) Operator(name string) {
	if name != "" {
		m.operator = name
	}
}

type choice struct {
	key, label string
	answer     ask.Answer
	temporary  bool
}

func (m Model) choices() []choice {
	if !m.writer || !ask.Answerable(m.q) {
		return nil
	}
	choices := []choice{{"x", "block", ask.Block, false}}
	if m.allow {
		choices = append(choices, choice{"o", "allow", ask.Allow, false})
	}
	if m.timed {
		for _, c := range choices {
			choices = append(choices, choice{strings.ToUpper(c.key), c.label + " for " + m.temporary.String(), c.answer, true})
		}
	}
	return choices
}

// Key returns the request to send, if any. Ignore repeated keys until the reply.
func (m *Model) Key(key string, now time.Time) (api.Request, bool) {
	if m.done || m.busy || now.Before(m.opens) {
		return api.Request{}, false
	}
	if key == "esc" {
		m.code, m.done = 3, true
		return api.Request{}, false
	}
	for _, c := range m.choices() {
		if key == c.key {
			req := ask.RuleFor(m.q, c.answer, now)
			if c.temporary {
				req.TTL = m.temporary.String()
			}
			m.busy, m.notice = true, ""
			return req, true
		}
	}
	return api.Request{}, false
}

// Refused allows another answer and leaves the daemon's reason visible.
func (m *Model) Refused(reason string) { m.busy, m.notice = false, reason }

// Rules closes the question if another client answered it.
func (m *Model) Rules(r table.Rules) {
	if Covered(m.q, r) {
		m.Answered()
	}
}

// Answered records a successful reply.
func (m *Model) Answered() { m.done = true }

// Done reports the exit code and whether the question has ended.
func (m Model) Done() (int, bool) { return m.code, m.done }

// Render sanitises each daemon-supplied line before adding layout.
func (m Model) Render() string {
	e := m.entry
	dst := e.Addr
	if e.Name != "" {
		dst = e.Name + " (" + dst + ")"
	}
	lines := []string{
		"Program      " + ask.Label(e.Program, e.Path, e.Comm),
		"Destination  " + dst,
		fmt.Sprintf("Connection   %s/%d   %s", e.Protocol, e.Port, e.Verdict),
	}
	if trace := ask.Trace(e.Trace, e.TraceCut); trace != "" {
		lines = append(lines, "Trace        "+trace)
	}
	if !m.writer {
		lines = append(lines, "only "+m.operator+" can answer")
	} else if !ask.Answerable(m.q) {
		lines = append(lines, "No executable path available")
	}
	if m.notice != "" {
		lines = append(lines, m.notice)
	}
	actions := []string{}
	for _, c := range m.choices() {
		actions = append(actions, "["+c.key+"] "+c.label)
	}
	actions = append(actions, "[esc] later")
	lines = append(lines, "", strings.Join(actions, "  "))
	for i, line := range lines {
		lines[i] = string(clean.Text(line))
	}
	return strings.Join(lines, "\n")
}
