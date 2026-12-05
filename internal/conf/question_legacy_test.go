// question_legacy_test.go: a refused question key does not fail Load (the controller's decision
// on task 4.1's review): the retired client's file loads, each refused key keeps its default
// with its problem recorded, the other keys are read as before, and a bad non-question key, a
// file over the size limit or one that is not TOML still fails Load.
package conf

import (
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/contract"
	"github.com/norandom/snitch/internal/contract/contracttest"
)

var questionKeys = []QuestionKey{KeyTerminal, KeyTemporary, KeySnooze, KeyCharset}

// problemCase is a file whose only refused key is the one under test, and what its problem says
// beyond config.toml and the key's name.
type problemCase struct {
	src  string
	want []string
}

// assertProblems loads each case and checks that Load succeeds, that key alone has a problem
// naming config.toml, the key and want, and that key holds its default.
func assertProblems(t *testing.T, key QuestionKey, cases []problemCase) {
	t.Helper()
	for _, tc := range cases {
		c, err := loadSrc(tc.src)
		if err != nil {
			t.Fatalf("Load(%.60q) failed on a question key: %v", tc.src, err)
		}
		p := c.Problem(key)
		if p == nil {
			t.Fatalf("Load(%.60q): no problem recorded for %s", tc.src, key)
		}
		for _, sub := range append([]string{"config.toml", string(key) + ":"}, tc.want...) {
			if !strings.Contains(p.Error(), sub) {
				t.Errorf("Load(%.60q): problem %q lacks %q", tc.src, p, sub)
			}
		}
		assertOnlyProblem(t, c, key)
	}
}

// assertOnlyProblem checks that key, and no other question key, has a problem and holds its default.
func assertOnlyProblem(t *testing.T, c Config, key QuestionKey) {
	t.Helper()
	for _, k := range questionKeys {
		if k != key && c.Problem(k) != nil {
			t.Fatalf("%s has a problem too: %v", k, c.Problem(k))
		}
	}
	d := Default()
	held := map[QuestionKey]bool{KeyTerminal: c.Terminal == nil, KeyTemporary: c.Temporary == d.Temporary,
		KeySnooze: c.Snooze == d.Snooze, KeyCharset: c.Charset == d.Charset}
	if !held[key] {
		t.Fatalf("refused %s did not keep its default: %+v", key, c)
	}
}

const legacyFile = `
periods = ["15m", "1h"]
since = "15m"
protect = ["curl"]
trial = "20m"
temporary = "1d"
snooze = "30s"
session = "/usr/bin/start-hyprland"
terminal = "foot --app-id=snitch-alert -e"
charset = "utf8"
`

func TestQuestionLegacyFileLoads(t *testing.T) {
	for _, src := range []string{legacyFile, strings.Replace(legacyFile, `"30s"`, `"1d"`, 1)} {
		assertLegacyLoaded(t, mustLoad(t, src))
	}
}

// assertLegacyLoaded checks a loaded legacyFile: the other keys read and the four question keys
// at their defaults; assertLegacyProblems checks their problems.
func assertLegacyLoaded(t *testing.T, c Config) {
	t.Helper()
	if c.Since != "15m" || len(c.Periods) != 2 || len(c.Protect) != 3 || c.Trial != 20*time.Minute {
		t.Fatalf("the other keys were not read: %+v", c)
	}
	d := Default()
	if c.Terminal != nil || c.Temporary != d.Temporary || c.Snooze != d.Snooze || c.Charset != d.Charset {
		t.Fatalf("refused question keys did not keep their defaults: %+v", c)
	}
	assertLegacyProblems(t, c)
}

// assertLegacyProblems checks that each question key has a problem naming it and quoting no
// value, and that WithSince keeps them.
func assertLegacyProblems(t *testing.T, c Config) {
	t.Helper()
	for _, k := range questionKeys {
		p := c.Problem(k)
		if p == nil || !strings.Contains(p.Error(), string(k)+":") || quotes(p.Error()) {
			t.Fatalf("%s: problem %v, want one naming the key and not quoting the value", k, p)
		}
	}
	if w, err := c.WithSince("1h"); err != nil || w.Problem(KeyTerminal) == nil {
		t.Fatalf("WithSince lost the recorded problems: %v", err)
	}
}

// quotes reports whether a problem quotes a value of legacyFile.
func quotes(msg string) bool {
	for _, v := range []string{"foot", "1d", "30s", "utf8"} {
		if strings.Contains(msg, v) {
			return true
		}
	}
	return false
}

// The keys outside the question fail Load as before, even beside refused question keys.
func TestQuestionOtherKeysStillFailLoad(t *testing.T) {
	for _, extra := range []string{`trial = "2h"`, `since = "2h"`, `periods = ["5m"]`, `resort = [0]`, `periods = [`} {
		src := strings.Replace(legacyFile, `trial = "20m"`, extra, 1)
		if _, err := loadSrc(src); err == nil || !strings.Contains(err.Error(), "config.toml") {
			t.Fatalf("Load with %s = %v, want an error", extra, err)
		}
	}
	if _, err := loadSrc(legacyFile + strings.Repeat("#", maxConfigBytes)); err == nil {
		t.Fatal("a file over the size limit loaded")
	}
}

func TestQuestionProblemNoneAndContract(t *testing.T) {
	for _, c := range []Config{Default(), mustLoad(t, "terminal = [\"foot\"]\nsnooze = \"5m\"")} {
		for _, k := range questionKeys {
			if err := c.Problem(k); err != nil {
				t.Fatalf("%s: unexpected problem %v", k, err)
			}
		}
	}
	contracttest.Panics(t, contract.Precondition, func() { _ = Default().Problem("trial") })
}
