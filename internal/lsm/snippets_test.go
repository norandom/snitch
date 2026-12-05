// snippets_test.go: the Hyprland snippets (desktop-split 4.8; requirements
// 3.2, 3.3, 4.1), hyprlang (snitch.conf) and Lua (snitch.lua), read by the
// readers of snippets_parse_test.go so no comment satisfies a behaviour check:
// each starts the watcher with -terminal and a terminal setting the class
// snitch-ask, binds SUPER+N to the question in that terminal and SUPER+SHIFT+N
// to the terminal UI, floats and centres the class in the rule for that class,
// names no KDE component, and starts the tray only in a comment; both agree.
// A red test stops a package; it touches no connection.
package lsm

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	confSnippetRelPath = "../../packaging/hyprland/snitch.conf"
	luaSnippetRelPath  = "../../packaging/hyprland/snitch.lua"
	askClass           = "snitch-ask"
	askKey             = "SUPER+N"       // the design's key for the pending question
	tuiKey             = "SUPER+SHIFT+N" // the design's key for the terminal UI
)

var kdeName = regexp.MustCompile(`(?i)kde|plasma|kwin|konsole|kdialog|kioclient|dolphin|breeze|knotify`)

// isSnitch reports whether a word names the snitch binary.
func isSnitch(word string) bool { return path.Base(word) == "snitch" }

// watcherTerminal returns the terminal words after "snitch watch -terminal".
func (s snippet) watcherTerminal() []string {
	for _, cmd := range s.autostart {
		f := strings.Fields(cmd)
		if len(f) > 3 && isSnitch(f[0]) && f[1] == "watch" && f[2] == "-terminal" {
			return f[3:]
		}
	}
	return nil
}

func setsClass(term []string) bool {
	return slices.ContainsFunc(term, func(w string) bool { return strings.Contains(w, askClass) })
}

// askRule returns the rule whose pattern matches exactly the question's
// class, with that rule's own effects; ok false when there is none.
func (s snippet) askRule() (winRule, bool) {
	for _, r := range s.rules {
		if matchesOnlyClass(r.class) {
			return r, true
		}
	}
	return winRule{}, false
}

// problems lists every promise the snippet breaks; empty means it keeps them.
// pos is the compositor's reading, neg the reading the negative checks use;
// raw is the file as written, comments included.
func problems(pos, neg snippet, raw string) []string {
	term := pos.watcherTerminal()
	rule, hasRule := pos.askRule()
	promises := []struct {
		kept bool
		msg  string
	}{
		{term != nil, "no session-start command `snitch watch -terminal TERMINAL...`"},
		{term == nil || setsClass(term), "the watcher's terminal does not set the class " + askClass},
		{runsAsk(strings.Fields(pos.binds[askKey]), term), askKey + " does not run `snitch ask` in the watcher's terminal: " + pos.binds[askKey]},
		{runsTUI(strings.Fields(pos.binds[tuiKey])), tuiKey + " does not run the terminal UI in a terminal: " + pos.binds[tuiKey]},
		{hasRule, "no window rule matching exactly the class " + askClass},
		{rule.float && rule.center, "the rule for " + askClass + " does not float and centre"},
		{!kdeName.MatchString(raw), "names a KDE component: " + kdeName.FindString(raw)},
		{!startsTray(neg), "starts the tray outside a comment"},
		{neg.unreadable == 0, "runs a command this test cannot read"},
	}
	var p []string
	for _, c := range promises {
		if !c.kept {
			p = append(p, c.msg)
		}
	}
	return p
}

// startsTray: a literal "snitch tray" in the code, or a command that the
// readers evaluated (variables and Lua concatenation of literals and string
// locals included) running snitch with the tray verb. A command built any
// other way counts as unreadable and fails its own promise.
func startsTray(s snippet) bool {
	return strings.Contains(s.code, "snitch tray") || slices.ContainsFunc(s.commands, func(c string) bool {
		f := strings.Fields(c)
		for i := 0; i+1 < len(f); i++ {
			if isSnitch(f[i]) && f[i+1] == "tray" {
				return true
			}
		}
		return false
	})
}

// runsAsk: the question key runs `snitch ask` in the watcher's terminal.
func runsAsk(cmd, term []string) bool {
	n := len(cmd)
	return n >= 3 && isSnitch(cmd[n-2]) && cmd[n-1] == "ask" && setsClass(term) && slices.Equal(cmd[:n-2], term)
}

func runsTUI(cmd []string) bool { return len(cmd) >= 2 && isSnitch(cmd[len(cmd)-1]) }

// matchesOnlyClass: the rule's pattern matches the class and nothing around it.
func matchesOnlyClass(pattern string) bool {
	re, err := regexp.Compile(pattern)
	return pattern != "" && err == nil && re.MatchString(askClass) && !re.MatchString("x"+askClass) && !re.MatchString(askClass+"x")
}

// snippetFiles: the include line and the tray start are documented in
// comments, so they are matched in the raw file, deliberately. The Lua
// include goes through pcall: a plain require of a removed file stops the
// rest of the user's configuration.
var snippetFiles = []struct {
	relPath, include, trayComment string
	parse                         func(string) (snippet, snippet)
}{
	{confSnippetRelPath, "#   source = /usr/share/snitch/hyprland/snitch.conf", "# exec-once = /usr/bin/snitch tray", parseConf},
	{luaSnippetRelPath, `--   pcall(require, "/usr/share/snitch/hyprland/snitch")`, `--     hl.exec_cmd("/usr/bin/snitch tray")`, parseLua},
}

// TestHyprlandSnippetsKeepTheirPromises (3.2, 3.3, 4.1): each snippet starts
// the watcher, binds both keys, floats the question's class, names no KDE
// component, documents its include line, and starts the tray in a comment only.
func TestHyprlandSnippetsKeepTheirPromises(t *testing.T) {
	for _, f := range snippetFiles {
		src := repoText(t, f.relPath)
		pos, neg := f.parse(src)
		for _, msg := range problems(pos, neg, src) {
			t.Errorf("%s: %s", f.relPath, msg)
		}
		for _, want := range []string{f.include, f.trayComment} {
			if !slices.Contains(strings.Split(src, "\n"), want) {
				t.Errorf("%s: the documented line %q is missing", f.relPath, want)
			}
		}
	}
}

// TestHyprlandSnippetsAgree: the two syntaxes do the same thing - the same
// terminal and class, the same commands on the same keys, the same rule.
func TestHyprlandSnippetsAgree(t *testing.T) {
	c, _ := parseConf(repoText(t, confSnippetRelPath))
	l, _ := parseLua(repoText(t, luaSnippetRelPath))
	if !slices.Equal(c.watcherTerminal(), l.watcherTerminal()) {
		t.Errorf("watcher terminal differs: conf %q, lua %q", c.watcherTerminal(), l.watcherTerminal())
	}
	for _, k := range []string{askKey, tuiKey} {
		if !slices.Equal(strings.Fields(c.binds[k]), strings.Fields(l.binds[k])) {
			t.Errorf("%s differs: conf %q, lua %q", k, c.binds[k], l.binds[k])
		}
	}
	cr, _ := c.askRule()
	lr, _ := l.askRule()
	if cr != lr {
		t.Errorf("rule for %s differs: conf %+v, lua %+v", askClass, cr, lr)
	}
}
