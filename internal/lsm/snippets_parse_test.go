// snippets_parse_test.go: readers for the two Hyprland snippet syntaxes, used
// by snippets_test.go (desktop-split 4.8). Each reader removes comments and
// reports what the snippet does: the commands it runs at session start, its
// exec binds by key, every exec command it finds, and its window rules, each
// rule with its own effects. A reader that cannot follow a command counts it,
// so the checks can refuse what they cannot read. Test code only; it touches
// no connection.
package lsm

import (
	"regexp"
	"strings"
)

// winRule is one window rule: its class pattern and its own effects.
type winRule struct {
	class         string
	float, center bool
}

// snippet is what a compositor snippet does once its comments are gone.
type snippet struct {
	autostart  []string          // commands run at session start
	binds      map[string]string // normalised key combination -> command
	commands   []string          // every exec command the reader finds
	unreadable int               // commands the reader could not evaluate
	rules      []winRule
	code       string // the text without comments
}

var (
	luaLocal     = regexp.MustCompile(`(?m)^\s*local\s+(\w+)\s*=\s*"([^"]*)"\s*$`)
	luaStart     = regexp.MustCompile(`(?s)hl\.on\(\s*"hyprland\.start"\s*,\s*function\s*\(\s*\)(.*?)\bend\s*\)`)
	luaExec      = regexp.MustCompile(`hl\.exec_cmd\(([^()]*)\)`)
	luaAnyExec   = regexp.MustCompile(`exec_(?:cmd|raw)\s*\(([^()]*)\)`)
	luaExecCall  = regexp.MustCompile(`exec_(?:cmd|raw)\s*\(`)
	luaBind      = regexp.MustCompile(`hl\.bind\(\s*"([^"]+)"\s*,\s*hl\.dsp\.exec_cmd\(([^()]*)\)\s*\)`)
	luaRule      = regexp.MustCompile(`(?s)hl\.window_rule\(\s*\{(.*?)\}\s*\)`)
	luaRuleClass = regexp.MustCompile(`match\s*=\s*\{\s*class\s*=\s*"([^"]+)"\s*,?\s*\}`)
	luaFloat     = regexp.MustCompile(`\bfloat\s*=\s*true\b`)
	luaCenter    = regexp.MustCompile(`\bcenter\s*=\s*true\b`)
)

// stripConf cuts each line at its first '#', also at an escaped '##'. It can
// only remove text, so a positive check (the watcher, the binds, the rule)
// never passes on text the compositor ignores.
func stripConf(src string) string { return cutLines(src, strings.IndexByte) }

// stripConfLoose cuts each line at its first '#' that is not part of '##'.
// It keeps at least what the compositor reads, whichever way hyprlang treats
// '##', so a negative check (no tray start) sees anything hidden after one.
func stripConfLoose(src string) string {
	return cutLines(src, func(l string, _ byte) int {
		for i := 0; i < len(l); i++ {
			if l[i] == '#' && i+1 < len(l) && l[i+1] == '#' {
				i++
			} else if l[i] == '#' {
				return i
			}
		}
		return -1
	})
}

func cutLines(src string, at func(string, byte) int) string {
	lines := strings.Split(src, "\n")
	for i, l := range lines {
		if j := at(l, '#'); j >= 0 {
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

// confCombo reads hyprlang's "MODS, KEY" (modifiers separated by spaces);
// any other form, such as the Lua "SUPER + N", reads as no key.
func confCombo(mods, key string) string {
	if strings.ContainsAny(mods+key, "+") || len(strings.Fields(key)) != 1 {
		return ""
	}
	return strings.ToUpper(strings.Join(append(strings.Fields(mods), strings.TrimSpace(key)), "+"))
}

// luaCombo reads the Lua "SUPER + SHIFT + N"; any other form, such as the
// hyprlang "SUPER, N", reads as no key.
func luaCombo(keys string) string {
	parts := strings.Split(keys, "+")
	for i, p := range parts {
		if len(strings.Fields(p)) != 1 {
			return ""
		}
		parts[i] = strings.TrimSpace(p)
	}
	return strings.ToUpper(strings.Join(parts, "+"))
}

// parseConf reads the snippet as the compositor would; the negative checks
// read the loose stripping's commands and code instead (see stripConfLoose).
func parseConf(src string) (pos, neg snippet) {
	return parseConfCode(stripConf(src)), parseConfCode(stripConfLoose(src))
}

func parseConfCode(code string) snippet {
	s := snippet{binds: map[string]string{}, code: code}
	vars := map[string]string{}
	var rule *winRule
	for _, raw := range strings.Split(code, "\n") {
		line := strings.TrimSpace(raw)
		for name, val := range vars {
			line = strings.ReplaceAll(line, name, val)
		}
		k, v, _ := strings.Cut(line, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch {
		case strings.HasPrefix(line, "windowrule") && strings.HasSuffix(line, "{"):
			s.rules = append(s.rules, winRule{})
			rule = &s.rules[len(s.rules)-1]
		case line == "}":
			rule = nil
		case rule != nil:
			rule.set(k, v)
		case strings.HasPrefix(k, "$"):
			vars[k] = v
		default:
			s.confKeyword(k, v)
		}
	}
	return s
}

// confKeyword records exec keywords (exec, exec-once, execr ...) and exec binds.
func (s *snippet) confKeyword(k, v string) {
	switch {
	case strings.HasPrefix(k, "exec"):
		s.commands = append(s.commands, v)
		if k == "exec-once" {
			s.autostart = append(s.autostart, v)
		}
	case strings.HasPrefix(k, "bind"):
		if p := strings.SplitN(v, ",", 4); len(p) == 4 && strings.HasPrefix(strings.TrimSpace(p[2]), "exec") {
			s.commands = append(s.commands, strings.TrimSpace(p[3]))
			if k == "bind" && strings.TrimSpace(p[2]) == "exec" {
				s.binds[confCombo(p[0], p[1])] = strings.TrimSpace(p[3])
			}
		}
	}
}

func (r *winRule) set(k, v string) {
	on := v == "yes" || v == "on" || v == "true" || v == "1"
	switch k {
	case "match:class":
		r.class = v
	case "float":
		r.float = on
	case "center":
		r.center = on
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

// luaCommands evaluates every exec_cmd and exec_raw call and counts the
// calls it could not evaluate.
func luaCommands(code string, vars map[string]string) ([]string, int) {
	var cmds []string
	unreadable := len(luaExecCall.FindAllString(code, -1))
	for _, m := range luaAnyExec.FindAllStringSubmatch(code, -1) {
		if v, ok := luaValue(m[1], vars); ok {
			cmds = append(cmds, v)
			unreadable--
		}
	}
	return cmds, unreadable
}

// parseLua reads the Lua snippet; its comments have one reading, so the
// negative checks read the same result.
func parseLua(src string) (pos, neg snippet) {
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
			s.binds[luaCombo(m[1])] = v
		}
	}
	s.commands, s.unreadable = luaCommands(s.code, vars)
	for _, m := range luaRule.FindAllStringSubmatch(s.code, -1) {
		if c := luaRuleClass.FindStringSubmatch(m[1]); c != nil {
			s.rules = append(s.rules, winRule{c[1], luaFloat.MatchString(m[1]), luaCenter.MatchString(m[1])})
		}
	}
	return s, s
}
