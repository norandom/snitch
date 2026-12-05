// question.go: the keys of the terminal question (requirement 4.5; design "cmd/snitch watch"):
// terminal, the command the watcher opens a question in, as an argument list; temporary, how
// long a temporary answer applies; snooze, how long a question closed with "later" stays quiet;
// charset, auto or ascii. A key the file leaves out keeps its default; terminal has none.
//
// Fail-safe implications: none on kernel egress. The file is the user's own: the watcher starts
// the terminal with the user's rights, temporary becomes the time-to-live of a rule request
// that the daemon bounds again, and snooze delays a question. An error names config.toml, the key and the reason but not the value, so a long or
// hostile value is not printed back.
package conf

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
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

// parseQuestion fills the question's keys of cfg from raw, keeping cfg's defaults for absent keys.
func parseQuestion(raw rawConfig, cfg *Config) error {
	var err error
	if cfg.Terminal, err = parseTerminal(raw.Terminal); err != nil {
		return err
	}
	if cfg.Temporary, err = parsePeriod("temporary", raw.Temporary, cfg.Temporary); err != nil {
		return err
	}
	if cfg.Snooze, err = parsePeriod("snooze", raw.Snooze, cfg.Snooze); err != nil {
		return err
	}
	cfg.Charset, err = parseCharset(raw.Charset, cfg.Charset)
	return err
}

// parseTerminal checks the terminal list. What its executor (the watcher's launcher) may
// assume of the result: it is nil, meaning unset (the cannot-start case), or a new list of 1 to
// 32 elements whose first is not empty; every element is valid UTF-8 of at most 4096 bytes
// without a control character (no NUL, newline, escape, DEL or C1 control); later elements may
// be empty; and each is the file's string unchanged: nothing is split on spaces, unquoted or
// expanded ($VAR, ~, globs). What it may not assume: that the first element names a file that
// exists or can run, or that it is an absolute path (a bare name is for exec's PATH lookup).
// It must pass the elements to exec as they are and must not join them into a shell string.
func parseTerminal(raw *[]string) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	if len(*raw) > maxTerminalArgs {
		return nil, fmt.Errorf("%s: terminal: at most %d arguments", configFile, maxTerminalArgs)
	}
	for i, arg := range *raw {
		if problem := terminalArgProblem(arg); problem != "" {
			return nil, fmt.Errorf("%s: terminal: argument %d %s", configFile, i+1, problem)
		}
	}
	if len(*raw) == 0 || (*raw)[0] == "" {
		return nil, nil
	}
	return slices.Clone(*raw), nil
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

// parsePeriod reads a duration key: whole seconds between minQuestionPeriod and maxQuestionPeriod.
func parsePeriod(key string, raw *string, fallback time.Duration) (time.Duration, error) {
	if raw == nil {
		return fallback, nil
	}
	d, err := time.ParseDuration(*raw)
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

// parseCharset reads the charset key: auto or ascii, nothing else.
func parseCharset(raw *string, fallback Charset) (Charset, error) {
	if raw == nil {
		return fallback, nil
	}
	if c := Charset(*raw); c == CharsetAuto || c == CharsetASCII {
		return c, nil
	}
	return "", fmt.Errorf("%s: charset: must be %s or %s", configFile, CharsetAuto, CharsetASCII)
}
