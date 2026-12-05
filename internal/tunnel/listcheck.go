// listcheck.go: how a scan holds a running program against the operator's list (listedAs), and
// the list's problems a scan finds, so that an entry that cannot take effect is visible: a path
// entry that does not resolve to a file without a symlink, and a name entry whose running
// program was refused as not sealed. Each problem names the entry's line, never its text, and
// is the same text on every scan that finds it, so a status line does not flap. Configuration
// problems (an entry that cannot list a program whatever runs) come first, in line order, then
// observations (a running program refused), in line order: the cap of maxListProblems cuts
// observations before configuration problems, so running unsealed programs of listed names cannot
// push a configuration problem into the count of the rest.
//
// Fail-safe implications: none on kernel egress. These problems only report; a refused entry
// stays refused.
package tunnel

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"syscall"
)

// note is one list problem of a scan: whether it is an observation of a running program rather
// than a configuration problem, the line of its entry, and its text.
type note struct {
	observed bool
	line     int
	text     string
}

// notes are the list problems of one scan, each once.
type notes map[note]bool

// add notes the problem why of the list's entry e.
func (n notes) add(list List, e entry, observed bool, why string) {
	n[note{observed: observed, line: e.line, text: list.problem(e, why)}] = true
}

// sorted are the notes' texts, configuration problems before observations and each by line
// number, at most maxListProblems of them and a count of the rest.
func (n notes) sorted() []string {
	keys := slices.SortedFunc(maps.Keys(n), func(a, b note) int {
		return cmp.Or(cmp.Compare(rank(a.observed), rank(b.observed)), cmp.Compare(a.line, b.line), cmp.Compare(a.text, b.text))
	})
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k.text)
	}
	if len(out) > maxListProblems {
		out = append(out[:maxListProblems], fmt.Sprintf("%d more tunnel list problems", len(out)-maxListProblems))
	}
	return out
}

// rank orders configuration problems (0) before observations (1).
func rank(observed bool) int {
	if observed {
		return 1
	}
	return 0
}

// checkPaths notes each path entry that does not resolve plainly to a file: such an entry can
// never list a program.
func checkPaths(list List, resolve func(string) (Resolved, error), found notes) {
	for _, p := range list.paths() {
		if _, err := resolve(p); err != nil {
			found.add(list, list.entries[p], false, unresolved(err))
		}
	}
}

// unresolved is why a path entry does not resolve, in words that do not change between scans.
func unresolved(err error) string {
	switch {
	case errors.Is(err, syscall.ELOOP):
		return "the path goes through a symlink, so it never lists a program; name the path without symlinks"
	case errors.Is(err, fs.ErrNotExist):
		return "no file at the path, so it lists no program"
	}
	return "the path does not resolve to a regular file, so it lists no program"
}

// listedAs is how the list names the executable exe running from path: a path entry counts when
// path resolves to exe, a name entry when it resolves to exe and the file is sealed. A path that
// does not resolve or resolves to another file is not listed, and says nothing of tcp. A name
// entry refused for want of a seal is noted.
func listedAs(list List, path string, exe Exe, resolve func(string) (Resolved, error), found notes) (tcp, listed bool) {
	byPath, byName := list.lookup(path)
	r, err := resolve(path)
	if err != nil || r.Exe != exe {
		return false, false
	}
	if byPath.ok {
		tcp, listed = byPath.tcp, true
	}
	if byName.ok && r.Sealed {
		tcp, listed = tcp || byName.tcp, true
	}
	if byName.ok && !r.Sealed {
		found.add(list, byName, true, "a running program of that name is not sealed (a regular file "+
			"owned by root with one link, not writable by group or others, on a mount without nosuid), "+
			"so it is not listed; name it by its path")
	}
	return tcp, listed
}
