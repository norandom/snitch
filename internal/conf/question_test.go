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
	assertLoadErrorCases(t, []loadErrCase{
		{"string", `terminal = "foot -e"`, []string{"config.toml", "terminal"}},
		{"mixed", `terminal = ["foot", 1]`, []string{"config.toml", "terminal"}},
		{"too_many", terminalSrc(maxTerminalArgs+1, 1), []string{"config.toml", "terminal", "at most 32 arguments"}},
		{"too_long", terminalSrc(1, maxTerminalArgBytes+1), []string{"config.toml", "terminal", "argument 1", "4096 bytes"}},
		{"nul", `terminal = ["foot", "a\u0000b"]`, []string{"config.toml", "terminal", "argument 2", "control character"}},
		{"newline", `terminal = ["foot\n"]`, []string{"config.toml", "terminal", "control character"}},
		{"del", `terminal = ["foot\u007f"]`, []string{"config.toml", "terminal", "control character"}},
		{"c1", `terminal = ["foot\u009b"]`, []string{"config.toml", "terminal", "control character"}},
	})
}

func TestQuestionPeriodsAndCharsetRejected(t *testing.T) {
	var cases []loadErrCase
	for _, key := range []string{"temporary", "snooze"} {
		for _, v := range []string{`"59s"`, `"24h1s"`, `"0s"`, `"-10m"`, `"bogus"`, `""`, `"1m0.5s"`, `15`} {
			cases = append(cases, loadErrCase{key + "=" + v, key + " = " + v, []string{"config.toml", key}})
		}
		cases = append(cases, loadErrCase{key + "_bounds", key + ` = "25h"`, []string{key, "between 1m and 24h"}})
	}
	for _, v := range []string{`"utf8"`, `""`, `"ASCII"`, `1`} {
		cases = append(cases, loadErrCase{"charset=" + v, "charset = " + v, []string{"config.toml", "charset"}})
	}
	cases = append(cases, loadErrCase{"charset_names", `charset = "utf8"`, []string{"auto", "ascii"}})
	assertLoadErrorCases(t, cases)
}

// An error names the key and the reason but does not quote the value, whatever its length.
func TestQuestionErrorsDoNotQuoteTheFile(t *testing.T) {
	mark := strings.Repeat("MARK", 300)
	for _, src := range []string{
		`terminal = ["` + mark + `", "a` + "\\u0000" + `"]`,
		`terminal = ["foot", "` + mark + `\n"]`,
		`temporary = "` + mark + `"`,
		`snooze = "` + mark + `"`,
		`charset = "` + mark + `"`,
	} {
		_, err := loadSrc(src)
		if err == nil || strings.Contains(err.Error(), "MARK") || len(err.Error()) > 200 {
			t.Fatalf("Load(%.40q...) error = %.300v, want an error that does not quote the value", src, err)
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
	if c.Terminal != nil && (c.Terminal[0] == "" || len(c.Terminal) > maxTerminalArgs) {
		t.Fatalf("terminal %q is neither unset nor a bounded list", c.Terminal)
	}
}
