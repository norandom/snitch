// trace.go: the one rendering of the process trace on screen (desktop-split 6.3, 6.4): the
// chain of ancestor processes that started a connection, nearest first as the wire lists it
// (api.TraceStep, on an event and on a table row). A step is named by the one naming rule of
// label.go (its configured name, else its executable's path) and by its pid when nobody could
// name it; the steps are joined by TraceSep, and a chain that goes on above its last step ends
// in TraceCutMark. The terminal UI's detail pane and the tray's question note render a trace
// through this one function, and the question popup (task 4.4) is to do the same, so none of
// them shows another trace than the one the daemon sent (an event's on the event line, a row's
// on the row); a surface that must shorten the line keeps the rendering's steps (StepName) and
// marks. The result is a plain string: the terminal UI and the tray's question note sanitise it
// (clean.Text), and the notification adapter escapes the body's markup words (internal/sni). A
// trace without a step renders nothing.
//
// Fail-safe implications: none on kernel egress. A pure function over the wire's strings:
// nothing is written, and the trace never feeds a rule (6.5).
package ask

import (
	"strconv"
	"strings"

	"github.com/norandom/snitch/internal/api"
)

// TraceSep separates two steps of a rendered trace. TraceCutMark closes a chain the kernel cut
// at its fixed depth (6.3): the chain goes on above its last step.
const (
	TraceSep     = " › "
	TraceCutMark = " … cut"
)

// Trace returns steps rendered as one line, nearest first, ending in the cut mark when cut is
// true; "" when there is no step.
func Trace(steps []api.TraceStep, cut bool) string {
	if len(steps) == 0 {
		return ""
	}
	names := make([]string, len(steps))
	for i, s := range steps {
		names[i] = StepName(s)
	}
	return strings.Join(names, TraceSep) + map[bool]string{true: TraceCutMark}[cut]
}

// StepName names one ancestor as Trace names it: by the naming rule of Label (a configured
// name, else its executable's path; a step carries no process name), else by its pid. Nothing
// is invented: a step the daemon could not name is shown as the pid the wire carries.
func StepName(s api.TraceStep) string {
	if (s.Program != "" && s.Program != Unknown) || s.Path != "" {
		return Label(s.Program, s.Path, "")
	}
	return "pid " + strconv.Itoa(s.Pid)
}
