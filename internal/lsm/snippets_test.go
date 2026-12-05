// snippets_test.go: the Hyprland snippets (desktop-split 4.8; requirements
// 3.2, 3.3, 4.1), hyprlang for 0.53 and Lua for 0.57, read without their
// comments so no comment satisfies a behaviour check: each starts the watcher with
// -terminal and a terminal setting the class snitch-ask, binds SUPER+N to the
// question in that terminal and SUPER+SHIFT+N to the terminal UI, floats and
// centres the class, names no KDE component and starts the tray only in a
// comment; both agree. A red test stops a package; it touches no connection.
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

// snippet is what a compositor snippet does once its comments are gone.
type snippet struct {
	autostart             []string          // commands run at session start
	binds                 map[string]string // normalised key combination -> command
	ruleClass             string            // the floating rule's class pattern
	ruleFloat, ruleCenter bool
	code                  string // the text without comments
}

var (
	kdeName      = regexp.MustCompile(`(?i)kde|plasma|kwin|konsole|kdialog|kioclient|dolphin|breeze|knotify`)
	luaLocal     = regexp.MustCompile(`(?m)^\s*local\s+(\w+)\s*=\s*"([^"]*)"\s*$`)
	luaStart     = regexp.MustCompile(`(?s)hl\.on\(\s*"hyprland\.start"\s*,\s*function\s*\(\s*\)(.*?)\bend\s*\)`)
	luaExec      = regexp.MustCompile(`hl\.exec_cmd\(([^()]*)\)`)
	luaBind      = regexp.MustCompile(`hl\.bind\(\s*"([^"]+)"\s*,\s*hl\.dsp\.exec_cmd\(([^()]*)\)\s*\)`)
	luaRule      = regexp.MustCompile(`(?s)hl\.window_rule\(\s*\{(.*?)\}\s*\)`)
	luaRuleClass = regexp.MustCompile(`match\s*=\s*\{\s*class\s*=\s*"([^"]+)"\s*,?\s*\}`)
)

// stripConf drops hyprlang comments. It cuts at every '#', also the escaped
// '##', so it can only remove text: a stricter reading never passes a check
// that the compositor's reading fails.
func stripConf(src string) string {
	lines := strings.Split(src, "\n")
	for i, l := range lines {
		if j := strings.IndexByte(l, '#'); j >= 0 {
			lines[i] = l[:j]
		}
	}
	return strings.Join(lines, "\n")
}

// stripLua drops Lua comments outside string literals: "--app-id" inside a
// string is code, "-- exec" at the start of a line is not.
func stripLua(src string) string {
	var b strings.Builder
	for i := 0; i < len(src); {
		rest := src[i:]
		switch {
		case rest[0] == '"' || rest[0] == '\'':
			j := luaStringEnd(rest)
			b.WriteString(rest[:j])
			i += j
		case strings.HasPrefix(rest, "--[["):
			i += endAfter(rest, "]]")
		case strings.HasPrefix(rest, "--"):
			i += endAfter(rest, "\n") - 1
		default:
			b.WriteByte(rest[0])
			i++
		}
	}
	return b.String()
}

// luaStringEnd returns the length of the quoted string that starts s.
func luaStringEnd(s string) int {
	for j := 1; j < len(s); j++ {
		switch s[j] {
		case '\\':
			j++
		case s[0], '\n':
			return j + 1
		}
	}
	return len(s)
}

// endAfter returns the offset past the first sep in s, else len(s)+1 (one past a missing newline).
func endAfter(s, sep string) int {
	if j := strings.Index(s, sep); j >= 0 {
		return j + len(sep)
	}
	return len(s) + 1
}

// combo normalises "SUPER SHIFT, N" and "SUPER + SHIFT + N" to "SUPER+SHIFT+N".
func combo(keys string) string {
	return strings.ToUpper(strings.Join(strings.Fields(strings.NewReplacer("+", " ", ",", " ").Replace(keys)), "+"))
}

func parseConf(src string) snippet {
	s := snippet{binds: map[string]string{}, code: stripConf(src)}
	vars := map[string]string{}
	inRule := false
	for _, raw := range strings.Split(s.code, "\n") {
		line := strings.TrimSpace(raw)
		for name, val := range vars {
			line = strings.ReplaceAll(line, name, val)
		}
		k, v, _ := strings.Cut(line, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch {
		case strings.HasPrefix(line, "windowrule") && strings.HasSuffix(line, "{"):
			inRule = true
		case line == "}":
			inRule = false
		case inRule:
			s.confRule(k, v)
		case strings.HasPrefix(k, "$"):
			vars[k] = v
		default:
			s.confKeyword(k, v)
		}
	}
	return s
}

// confKeyword records an exec-once command or an exec bind.
func (s *snippet) confKeyword(k, v string) {
	switch k {
	case "exec-once":
		s.autostart = append(s.autostart, v)
	case "bind":
		if p := strings.SplitN(v, ",", 4); len(p) == 4 && strings.TrimSpace(p[2]) == "exec" {
			s.binds[combo(p[0]+","+p[1])] = strings.TrimSpace(p[3])
		}
	}
}

func (s *snippet) confRule(k, v string) {
	on := v == "yes" || v == "on" || v == "true" || v == "1"
	switch k {
	case "match:class":
		s.ruleClass = v
	case "float":
		s.ruleFloat = on
	case "center":
		s.ruleCenter = on
	}
}

// luaValue evaluates a concatenation of string literals and the file's
// string locals; anything else yields ok false.
func luaValue(expr string, vars map[string]string) (string, bool) {
	var b strings.Builder
	for _, part := range strings.Split(expr, "..") {
		part = strings.TrimSpace(part)
		if v, ok := vars[part]; ok {
			b.WriteString(v)
		} else if len(part) >= 2 && part[0] == '"' && part[len(part)-1] == '"' {
			b.WriteString(part[1 : len(part)-1])
		} else {
			return "", false
		}
	}
	return b.String(), true
}

func parseLua(src string) snippet {
	s := snippet{binds: map[string]string{}, code: stripLua(src)}
	vars := map[string]string{}
	for _, m := range luaLocal.FindAllStringSubmatch(s.code, -1) {
		vars[m[1]] = m[2]
	}
	for _, start := range luaStart.FindAllStringSubmatch(s.code, -1) {
		for _, m := range luaExec.FindAllStringSubmatch(start[1], -1) {
			if v, ok := luaValue(m[1], vars); ok {
				s.autostart = append(s.autostart, v)
			}
		}
	}
	for _, m := range luaBind.FindAllStringSubmatch(s.code, -1) {
		if v, ok := luaValue(m[2], vars); ok {
			s.binds[combo(m[1])] = v
		}
	}
	for _, m := range luaRule.FindAllStringSubmatch(s.code, -1) {
		if c := luaRuleClass.FindStringSubmatch(m[1]); c != nil {
			s.ruleClass = c[1]
			s.ruleFloat = regexp.MustCompile(`\bfloat\s*=\s*true\b`).MatchString(m[1])
			s.ruleCenter = regexp.MustCompile(`\bcenter\s*=\s*true\b`).MatchString(m[1])
		}
	}
	return s
}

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

// problems lists every promise the snippet breaks; empty means it keeps them.
func (s snippet) problems() []string {
	term := s.watcherTerminal()
	promises := []struct {
		kept bool
		msg  string
	}{
		{term != nil, "no session-start command `snitch watch -terminal TERMINAL...`"},
		{term == nil || setsClass(term), "the watcher's terminal does not set the class " + askClass},
		{runsAsk(strings.Fields(s.binds[askKey]), term), askKey + " does not run `snitch ask` in the watcher's terminal: " + s.binds[askKey]},
		{runsTUI(strings.Fields(s.binds[tuiKey])), tuiKey + " does not run the terminal UI in a terminal: " + s.binds[tuiKey]},
		{matchesOnlyClass(s.ruleClass), "no window rule matching exactly the class " + askClass + ": " + s.ruleClass},
		{s.ruleFloat && s.ruleCenter, "the window rule does not float and centre"},
		{!kdeName.MatchString(s.code), "names a KDE component: " + kdeName.FindString(s.code)},
		{!strings.Contains(s.code, "snitch tray"), "starts the tray outside a comment"},
	}
	var p []string
	for _, c := range promises {
		if !c.kept {
			p = append(p, c.msg)
		}
	}
	return p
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

var snippetFiles = []struct {
	relPath, trayComment string
	parse                func(string) snippet
}{
	{confSnippetRelPath, "# exec-once = /usr/bin/snitch tray", parseConf},
	{luaSnippetRelPath, `hl.exec_cmd("/usr/bin/snitch tray")`, parseLua},
}

// TestHyprlandSnippetsKeepTheirPromises (3.2, 3.3, 4.1): each snippet starts
// the watcher, binds both keys, floats the question's class, names no KDE
// component, and carries the tray's start as a comment only.
func TestHyprlandSnippetsKeepTheirPromises(t *testing.T) {
	for _, f := range snippetFiles {
		src := repoText(t, f.relPath)
		for _, msg := range f.parse(src).problems() {
			t.Errorf("%s: %s", f.relPath, msg)
		}
		if !strings.Contains(src, f.trayComment) {
			t.Errorf("%s: the commented tray start %q is missing", f.relPath, f.trayComment)
		}
	}
}

// TestHyprlandSnippetsAgree: the two syntaxes do the same thing - the same
// terminal and class, the same commands on the same keys, the same rule.
func TestHyprlandSnippetsAgree(t *testing.T) {
	c := parseConf(repoText(t, confSnippetRelPath))
	l := parseLua(repoText(t, luaSnippetRelPath))
	if !slices.Equal(c.watcherTerminal(), l.watcherTerminal()) {
		t.Errorf("watcher terminal differs: conf %q, lua %q", c.watcherTerminal(), l.watcherTerminal())
	}
	for _, k := range []string{askKey, tuiKey} {
		if !slices.Equal(strings.Fields(c.binds[k]), strings.Fields(l.binds[k])) {
			t.Errorf("%s differs: conf %q, lua %q", k, c.binds[k], l.binds[k])
		}
	}
	if c.ruleClass != l.ruleClass {
		t.Errorf("rule class differs: conf %q, lua %q", c.ruleClass, l.ruleClass)
	}
}
