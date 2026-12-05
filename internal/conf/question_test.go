// question_test.go: the question's keys (requirement 4.5): terminal, temporary, snooze and
// charset. Their defaults, valid values at the bounds, the unset terminal, a terminal kept
// verbatim (no splitting, no expansion), rejected values whose errors name config.toml and the
// key, and errors that do not quote the value.
package conf

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func loadSrc(src string) (Config, error) {
	return Load(func() ([]byte, error) { return []byte(src), nil })
}

func TestQuestionDefaults(t *testing.T) {
	for name, c := range map[string]Config{"Default": Default(), "absent keys": mustLoad(t, `since = "1h"`)} {
		if c.Terminal != nil || c.Temporary != 15*time.Minute || c.Snooze != 10*time.Minute || c.Charset != CharsetAuto {
			t.Fatalf("%s: terminal/temporary/snooze/charset = %q/%v/%v/%q, want unset/15m/10m/auto",
				name, c.Terminal, c.Temporary, c.Snooze, c.Charset)
		}
	}
}

func mustLoad(t *testing.T, src string) Config {
	t.Helper()
	c, err := loadSrc(src)
	if err != nil {
		t.Fatalf("Load(%q): %v", src, err)
	}
	return c
}

func TestQuestionValidValues(t *testing.T) {
	c := mustLoad(t, "terminal = [\"foot\", \"--app-id=snitch-ask\", \"-e\"]\ntemporary = \"1h\"\nsnooze = \"90s\"\ncharset = \"ascii\"\n")
	if !reflect.DeepEqual(c.Terminal, []string{"foot", "--app-id=snitch-ask", "-e"}) ||
		c.Temporary != time.Hour || c.Snooze != 90*time.Second || c.Charset != CharsetASCII {
		t.Fatalf("got %q %v %v %q", c.Terminal, c.Temporary, c.Snooze, c.Charset)
	}
	for _, tc := range []struct {
		src       string
		temp, snz time.Duration
	}{
		{"temporary = \"1m\"\nsnooze = \"1m\"", time.Minute, time.Minute},
		{"temporary = \"24h\"\nsnooze = \"24h\"", 24 * time.Hour, 24 * time.Hour},
	} {
		if c := mustLoad(t, tc.src); c.Temporary != tc.temp || c.Snooze != tc.snz {
			t.Fatalf("Load(%q) = %v/%v, want %v/%v", tc.src, c.Temporary, c.Snooze, tc.temp, tc.snz)
		}
	}
	if c := mustLoad(t, `charset = "auto"`); c.Charset != CharsetAuto {
		t.Fatalf("charset auto = %q", c.Charset)
	}
}

// The terminal is an argument list taken verbatim: spaces, $, ~ and quotes stay in their
// element, nothing is split or expanded, and the maximum count and length are accepted.
func TestQuestionTerminalVerbatim(t *testing.T) {
	want := []string{"my term", "$HOME", "~/x", `"a b"`, "-e", ""}
	c := mustLoad(t, `terminal = ["my term", "$HOME", "~/x", "\"a b\"", "-e", ""]`)
	if !reflect.DeepEqual(c.Terminal, want) {
		t.Fatalf("Terminal = %q, want %q", c.Terminal, want)
	}
	if c := mustLoad(t, terminalSrc(maxTerminalArgs, maxTerminalArgBytes)); len(c.Terminal) != maxTerminalArgs {
		t.Fatalf("the maximum terminal was not accepted: %d elements", len(c.Terminal))
	}
}

// terminalSrc is a terminal key of n elements of size bytes each.
func terminalSrc(n, size int) string {
	el := fmt.Sprintf("%q", strings.Repeat("a", size))
	return "terminal = [" + strings.Repeat(el+", ", n-1) + el + "]"
}

func TestQuestionTerminalUnset(t *testing.T) {
	for _, src := range []string{`terminal = []`, `terminal = [""]`, `terminal = ["", "foot"]`} {
		if c := mustLoad(t, src); c.Terminal != nil {
			t.Fatalf("Load(%q) Terminal = %q, want unset", src, c.Terminal)
		}
	}
}

func TestQuestionTerminalRejected(t *testing.T) {
	assertProblems(t, KeyTerminal, []problemCase{
		{`terminal = "foot -e"`, []string{"must be a list of strings"}},
		{`terminal = ["foot", 1]`, []string{"argument 2 is not a string"}},
		{`terminal = [["foot"]]`, []string{"argument 1 is not a string"}},
		{terminalSrc(maxTerminalArgs+1, 1), []string{"at most 32 arguments"}},
		{terminalSrc(1, maxTerminalArgBytes+1), []string{"argument 1", "4096 bytes"}},
		{`terminal = ["foot", "a\u0000b"]`, []string{"argument 2", "control character"}},
		{`terminal = ["foot\n"]`, []string{"control character"}},
		{`terminal = ["foot\u007f"]`, []string{"control character"}},
		{`terminal = ["foot\u009b"]`, []string{"control character"}},
	})
}

func TestQuestionPeriodsAndCharsetRejected(t *testing.T) {
	for _, key := range []QuestionKey{KeyTemporary, KeySnooze} {
		var cases []problemCase
		for _, v := range []string{`"59s"`, `"24h1s"`, `"0s"`, `"-10m"`, `"bogus"`, `""`, `"1m0.5s"`, `15`, `"1d"`, `"30s"`} {
			cases = append(cases, problemCase{string(key) + " = " + v, nil})
		}
		cases = append(cases, problemCase{string(key) + ` = "25h"`, []string{"between 1m and 24h"}})
		assertProblems(t, key, cases)
	}
	var cases []problemCase
	for _, v := range []string{`"utf8"`, `""`, `"ASCII"`, `1`, `["ascii"]`} {
		cases = append(cases, problemCase{"charset = " + v, []string{"auto", "ascii"}})
	}
	assertProblems(t, KeyCharset, cases)
}

// A problem names the key and the reason but does not quote the value, whatever its length.
func TestQuestionErrorsDoNotQuoteTheFile(t *testing.T) {
	mark := strings.Repeat("MARK", 300)
	for src, key := range map[string]QuestionKey{
		`terminal = ["` + mark + `", "a` + "\\u0000" + `"]`: KeyTerminal,
		`terminal = ["foot", "` + mark + `\n"]`:             KeyTerminal,
		`terminal = "` + mark + `"`:                         KeyTerminal,
		`temporary = "` + mark + `"`:                        KeyTemporary,
		`snooze = "` + mark + `"`:                           KeySnooze,
		`charset = "` + mark + `"`:                          KeyCharset,
	} {
		c := mustLoad(t, src)
		if err := c.Problem(key); err == nil || strings.Contains(err.Error(), "MARK") || len(err.Error()) > 200 {
			t.Fatalf("Load(%.40q...) problem = %.300v, want one that does not quote the value", src, err)
		}
	}
}

// assertValidQuestion is the fuzz target's check of the question's keys on a loaded config.
func assertValidQuestion(t *testing.T, c Config) {
	t.Helper()
	if c.Temporary < minQuestionPeriod || c.Temporary > maxQuestionPeriod ||
		c.Snooze < minQuestionPeriod || c.Snooze > maxQuestionPeriod {
		t.Fatalf("temporary/snooze %v/%v out of bounds", c.Temporary, c.Snooze)
	}
	if c.Charset != CharsetAuto && c.Charset != CharsetASCII {
		t.Fatalf("charset %q", c.Charset)
	}
	assertValidTerminal(t, c)
}

// assertValidTerminal checks that the terminal is unset or a bounded list, and unset when refused.
func assertValidTerminal(t *testing.T, c Config) {
	t.Helper()
	if c.Terminal != nil && (c.Terminal[0] == "" || len(c.Terminal) > maxTerminalArgs) {
		t.Fatalf("terminal %q is neither unset nor a bounded list", c.Terminal)
	}
	if c.Problem(KeyTerminal) != nil && c.Terminal != nil {
		t.Fatalf("a refused terminal is set: %q", c.Terminal)
	}
}
