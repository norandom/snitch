// notes.go: the texts of the state notices (7.1 to 7.6), the question (5.1, 5.2, 5.3, 5.6) and
// the outcome of an answer (6.7, 6.8), one function per kind. Texts are plain; the notification
// adapter escapes them for body markup. A notice never has actions and closes on its own: 10 s,
// or 30 s and urgent for the attention states (kill switch, rules error, daemon gone), so those
// are not missed (7.8, design "Notices").
//
// Fail-safe implications: words only. No notice offers a button, so none can change the
// daemon. The texts claim only what the tray knows: an API without answer is not proof that
// the kernel side failed open, so the gone notice does not say so.
package tray

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/clean"
	"github.com/norandom/snitch/internal/client"
)

// The lifetimes of a notice, and of a question's note.
const (
	noticeTime    = 10 * time.Second
	attentionTime = 30 * time.Second
	questionTime  = 60 * time.Second
)

// notice is a plain note that closes after 10 s.
func notice(summary, body string) Note {
	return Note{Summary: "snitch: " + summary, Body: body, Timeout: noticeTime}
}

// attention is a notice for an attention state: urgent and 30 s.
func attention(summary, body string) Note {
	return Note{Summary: "snitch: " + summary, Body: body, Timeout: attentionTime, Urgent: true}
}

// noteTrial is a trial that started, its deadline in the tray's zone (7.1).
func noteTrial(deadline string, loc *time.Location) Note {
	at := deadline
	if t, err := time.Parse(time.RFC3339, deadline); err == nil {
		at = t.In(loc).Format("15:04 (2006-01-02)")
	}
	return notice("trial started", "Connections no rule allows are blocked until "+at+
		", then the daemon returns to monitor.")
}

// noteEnded is enforcement that ended, with the daemon's reason when one arrived (7.2).
func noteEnded(reason string) Note {
	if reason == "" {
		reason = "the daemon is in monitor mode"
	}
	return notice("enforcement ended", "Back to monitor: "+reason+".")
}

// noteKept is enforcement kept across reboots (7.3).
func noteKept() Note {
	return notice("enforce kept", "Enforcement stays on, also after a reboot, until it is unkept.")
}

// noteUnkept is kept enforcement given up, with the daemon's reason when one arrived (7.3);
// monitor says when the same change returned the daemon to monitor, like noteEnded.
func noteUnkept(reason string, monitor bool) Note {
	if reason == "" {
		reason = "enforcement is no longer kept"
	}
	if monitor {
		reason = "Back to monitor: " + reason
	}
	return notice("enforce unkept", reason+".")
}

// noteKill is the kill switch set or cleared (7.4).
func noteKill(set bool) Note {
	if set {
		return attention("kill switch set", "The kernel allows every connection until the kill switch is cleared.")
	}
	return notice("kill switch cleared", "The kernel decides by the rules again.")
}

// noteRulesError is a rules error with the daemon's text (7.5).
func noteRulesError(text string) Note {
	return attention("rules error", text)
}

// noteRulesOK is a rules error that cleared (7.5).
func noteRulesOK() Note {
	return notice("rules load again", "The rules error is gone.")
}

// noteBlind is the kernel hook inactive notice, with the daemon's sanitised reason (6.4).
func noteBlind(h *api.HookStatus) Note {
	body := ""
	if h != nil {
		body = strings.TrimSpace(string(clean.Text(h.Reason)))
	}
	if body == "" {
		body = "Connections are neither seen nor blocked."
	}
	return attention(Blind.String(), body)
}

// noteGone is a daemon gone for 10 s, with the Down reason and when it went (7.6).
func noteGone(reason string, since time.Time, loc *time.Location) Note {
	if reason == "" {
		reason = client.NotRunning
	}
	return attention("daemon "+reason, "No answer from snitchd's API since "+
		since.In(loc).Format("15:04:05")+"; the tray retries on its own.")
}

// noteBack is the daemon back after a noticed loss (7.6).
func noteBack() Note {
	return notice("daemon back", "snitchd answers again.")
}

// noteQuestion is the question about one connection (5.1, 5.2, 5.3, 5.6): who, where, how, what
// happened, the counts when not zero, and the actions for a writer whose notification service
// shows buttons (6.1). The program is named by the one naming rule the terminal UI shares
// (questionNames and ask.Label), so the daemon's wire name "unknown" is never shown; when the
// event carries a process trace, a Started by line follows the program's lines, rendered as
// the UI's detail pane renders it before fitting it to the terminal (ask.Trace, desktop-split
// 6.4). Every line of the body (bodyOf) and the summary pass through clean.Text, which
// replaces control characters, bidi controls, invisible formatters and invalid UTF-8. A
// reader's note says only the operator can decide (6.9), an unanswerable one that the program
// cannot be identified (6.5); neither has actions. There is never a "default" action, so a
// click on the body answers nothing (6.10). The note expires after 60 s, the same time
// after which the tray itself closes it as unanswered (5.7, task 3.4); a blocked connection is
// urgent.
func noteQuestion(q ask.Question, waiting, dropped int, act, writer bool) Note {
	e := q.Event
	lines := questionNames(e)
	if trace := ask.Trace(e.Trace, e.TraceCut); trace != "" {
		lines = append(lines, "Started by: "+trace)
	}
	if e.Name != "" {
		lines = append(lines, "Name: "+e.Name)
	}
	lines = append(lines, "Address: "+e.Addr, "Port: "+strconv.Itoa(int(e.Port)), "Protocol: "+e.Protocol)
	if q.Blocked {
		lines = append(lines, "The connection was blocked: no rule allows it.")
	} else {
		lines = append(lines, "The connection was allowed, not yet decided: the daemon monitors.")
	}
	if waiting > 0 || dropped > 0 {
		lines = append(lines, fmt.Sprintf("%d more waiting, %d dropped.", waiting, dropped))
	}
	n := Note{Summary: string(clean.Text("snitch: " + ask.Label(e.Program, e.Path, e.Comm) + " wants " + q.Key.Dest)),
		Timeout: questionTime, Urgent: q.Blocked}
	switch {
	case !ask.Answerable(q):
		lines = append(lines, "No answer: the program cannot be identified.")
	case !writer:
		lines = append(lines, "No answer here: only the operator can decide.")
	case act:
		n.Actions = []Action{{Key: "allow", Label: "Allow"}, {Key: "block", Label: "Block"}}
	}
	n.Body = bodyOf(lines)
	return n
}

// bodyOf joins a question's lines into its body, each line cleaned (clean.Text): a program's
// path, a step of its trace, a name or a process name comes from the wire, and a line break, a
// bidi control or another character clean.Text replaces must not reshape the question.
func bodyOf(lines []string) string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = string(clean.Text(l))
	}
	return strings.Join(out, "\n")
}

// questionNames are the lines that name the question's program, by the one naming rule the
// terminal UI shares (ask.Label, 5.2, 5.3): a configured program by its name, followed by its
// executable's path when the event carries one; a program outside the rules file by that path
// alone, once; an event with neither by the label unidentified, with its process name on its
// own line when it carries one.
func questionNames(e api.Event) []string {
	label := ask.Label(e.Program, e.Path, e.Comm)
	if e.Program != "" && e.Program != ask.Unknown {
		lines := []string{"Program: " + label}
		if e.Path != "" {
			lines = append(lines, "Path: "+e.Path)
		}
		return lines
	}
	if e.Path != "" {
		return []string{"Program: " + label}
	}
	lines := []string{"Program: " + ask.Unidentified}
	if e.Comm != "" {
		lines = append(lines, "Process: "+e.Comm)
	}
	return lines
}

// noteRuleAdded is the daemon's outcome sentence for an accepted rule (6.7).
func noteRuleAdded(text string) Note {
	if text == "" {
		text = "The daemon added the rule."
	}
	return notice("rule added", text)
}

// noteRuleFailed is a rule the daemon refused or did not answer about (6.8): no rule was
// written, and the connection may ask again.
func noteRuleFailed(err string) Note {
	return notice("rule not added", err+"\nNo rule was written; the connection may ask again.")
}
