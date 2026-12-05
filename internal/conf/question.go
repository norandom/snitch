// question.go: the keys of the terminal question (requirement 4.5; design "cmd/snitch watch"):
// terminal, the command the watcher opens a question in, as an argument list; temporary, how
// long a temporary answer applies; snooze, how long a settled question (answered, or closed with
// "later") stays quiet; charset, auto or ascii. A key the file leaves out keeps its default;
// terminal has none.
//
// A problem in one of these four keys does not fail Load when its value is one TOML can
// represent (a value TOML itself rejects, such as an integer beyond 64 bits or an impossible
// date, fails Load as invalid TOML, whatever its key): the key keeps its default (terminal
// stays unset) and the problem is recorded for Config.Problem, so that a verb refuses on the
// keys it uses and on no others. Before these keys were read they were ignored, and the
// retired client's file (terminal as a string, periods such as 1d or 30s) must not stop the
// terminal UI or `snitch default allow` in a deny trial.
//
// Fail-safe implications: none on kernel egress. The file is the user's own: the watcher starts
// the terminal with the user's rights, temporary becomes the time-to-live of a rule request
// that the daemon bounds again, and snooze delays a question. A problem names config.toml, the
// key and the reason but not the value, so a long or hostile value is not printed back.
package conf

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/norandom/snitch/internal/contract"
)

const (
	maxTerminalArgs     = 32               // the most elements the terminal list may hold
	maxTerminalArgBytes = 4096             // the longest element in bytes, the kernel's PATH_MAX
	minQuestionPeriod   = time.Minute      // task 4.2's shortest time-to-live
	maxQuestionPeriod   = 24 * time.Hour   // task 4.2's longest time-to-live
	defaultTemporary    = 15 * time.Minute // requirement 4.4
	defaultSnooze       = 10 * time.Minute // requirement 4.5, the tray's snooze (5.4)
)

// The bounds keep a snooze from asking again almost at once, or from acting as a silent rule
// for days; a temporary answer takes the time-to-live range of the rule request (task 4.2).

// Charset is the user's choice of characters for the question and the map: CharsetAuto leaves
// it to the view, CharsetASCII asks for ASCII only.
type Charset string

const (
	CharsetAuto  Charset = "auto"
	CharsetASCII Charset = "ascii"
)

// QuestionKey names one of the four keys whose problems Load records instead of failing.
type QuestionKey string

const (
	KeyTerminal  QuestionKey = "terminal"
	KeyTemporary QuestionKey = "temporary"
	KeySnooze    QuestionKey = "snooze"
	KeyCharset   QuestionKey = "charset"
)

// Problem returns why the file's value of a question key was not taken, nil when the key was
// absent or valid; the Config then holds the key's default (Terminal stays nil). The contract
// for the verbs (tasks 4.5 and 4.6): a verb that uses a question key checks its Problem and
// refuses on it, showing the error. `snitch watch` given -terminal on its command line does not
// consult the configured terminal at all; without -terminal, a terminal with a Problem is the
// cannot-start case of requirement 4.10, the same path as an unset terminal, with the Problem
// as the reason shown. The terminal UI, egress and default need not refuse on these Problems.
// Asking about any other key is a programming error.
func (c Config) Problem(k QuestionKey) error {
	contract.Require(k == KeyTerminal || k == KeyTemporary || k == KeySnooze || k == KeyCharset,
		"conf.Config.Problem: not a question key")
	return c.problems[k]
}

// parseQuestion fills the question's keys of cfg from raw. A key that is absent keeps cfg's
// default; a key whose value is refused keeps it too and has its problem recorded. The map is
// built here and never written afterwards, so copies of the Config may share it.
func parseQuestion(raw rawConfig, cfg *Config) {
	problems := make(map[QuestionKey]error)
	if t, err := parseTerminal(raw.Terminal); err != nil {
		problems[KeyTerminal] = err
	} else {
		cfg.Terminal = t
	}
	if d, err := parsePeriod(KeyTemporary, raw.Temporary, cfg.Temporary); err != nil {
		problems[KeyTemporary] = err
	} else {
		cfg.Temporary = d
	}
	if d, err := parsePeriod(KeySnooze, raw.Snooze, cfg.Snooze); err != nil {
		problems[KeySnooze] = err
	} else {
		cfg.Snooze = d
	}
	if c, err := parseCharset(raw.Charset, cfg.Charset); err != nil {
		problems[KeyCharset] = err
	} else {
		cfg.Charset = c
	}
	if len(problems) > 0 {
		cfg.problems = problems
	}
}

// parseTerminal checks the terminal value, decoded untyped so that a string or a list of other
// types reaches this check. What its executor (the watcher's launcher, task 4.6) may assume of
// the result: it is nil, meaning unset (the cannot-start case), or a new list of 1 to 32
// elements whose first is not empty; every element is valid UTF-8 of at most 4096 bytes
// without a control character (Unicode category Cc: no NUL, newline, escape, DEL or C1
// control); later elements may be empty; and each is the file's string unchanged: nothing is
// split on spaces, unquoted or expanded ($VAR, ~, globs). What it may not assume: that the
// first element names a file that exists or can run; that it is an absolute path (a bare name
// is for exec's PATH lookup, and exec refuses a PATH hit in the current directory with
// exec.ErrDot; a relative first element containing a slash resolves against the watcher's
// working directory); that the list may be appended to in place (Config copies share it, so
// copy it before appending the ask verb's arguments); or that the elements are safe to print
// (bidi and other format characters, category Cf, pass this check, so a log line shows the
// command through internal/clean). It must pass the elements to exec as they are and must not
// join them into a shell string.
func parseTerminal(raw any) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%s: terminal: must be a list of strings", configFile)
	}
	if len(list) > maxTerminalArgs {
		return nil, fmt.Errorf("%s: terminal: at most %d arguments", configFile, maxTerminalArgs)
	}
	out := make([]string, len(list))
	for i, el := range list {
		arg, ok := el.(string)
		problem := "is not a string"
		if ok {
			problem = terminalArgProblem(arg)
		}
		if problem != "" {
			return nil, fmt.Errorf("%s: terminal: argument %d %s", configFile, i+1, problem)
		}
		out[i] = arg
	}
	if len(out) == 0 || out[0] == "" {
		return nil, nil
	}
	return slices.Clip(out), nil
}

// terminalArgProblem says what is wrong with one element of the terminal list, "" when nothing.
func terminalArgProblem(arg string) string {
	switch {
	case len(arg) > maxTerminalArgBytes:
		return fmt.Sprintf("is longer than %d bytes", maxTerminalArgBytes)
	case !utf8.ValidString(arg):
		return "is not valid UTF-8"
	case strings.ContainsFunc(arg, unicode.IsControl):
		return "holds a control character"
	}
	return ""
}

// parsePeriod reads a duration key: a string of whole seconds between minQuestionPeriod and
// maxQuestionPeriod. fallback is returned for an absent key.
func parsePeriod(key QuestionKey, raw any, fallback time.Duration) (time.Duration, error) {
	if raw == nil {
		return fallback, nil
	}
	s, ok := raw.(string)
	if !ok {
		return 0, fmt.Errorf("%s: %s: must be a string such as \"10m\"", configFile, key)
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%s: %s: not a duration such as 10m or 1h30m", configFile, key)
	}
	if d%time.Second != 0 {
		return 0, fmt.Errorf("%s: %s: must be whole seconds", configFile, key)
	}
	if d < minQuestionPeriod || d > maxQuestionPeriod {
		return 0, fmt.Errorf("%s: %s: must be between 1m and 24h", configFile, key)
	}
	return d, nil
}

// parseCharset reads the charset key: auto or ascii, nothing else. fallback is returned for an
// absent key.
func parseCharset(raw any, fallback Charset) (Charset, error) {
	if raw == nil {
		return fallback, nil
	}
	if s, ok := raw.(string); ok && (Charset(s) == CharsetAuto || Charset(s) == CharsetASCII) {
		return Charset(s), nil
	}
	return "", fmt.Errorf("%s: charset: must be %s or %s", configFile, CharsetAuto, CharsetASCII)
}
