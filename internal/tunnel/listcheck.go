// listcheck.go: how a scan holds a running program against the operator's list (listedAs), and
// the list's problems a scan finds, so that an entry that cannot take effect is visible: a path
// entry that does not resolve to a file without a symlink, and a name entry whose running
// program was refused as not sealed. Each problem names the entry's line, never its text, and
// is the same text on every scan that finds it, so a status line does not flap.
//
// Fail-safe implications: none on kernel egress. These problems only report; a refused entry
// stays refused.
package tunnel

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"syscall"
)

// notes are the list problems of one scan, each once.
type notes map[string]bool

// sorted are the notes in a stable order, at most maxListProblems of them and a count of the rest.
func (n notes) sorted() []string {
	out := make([]string, 0, len(n))
	for k := range n {
		out = append(out, k)
	}
	slices.Sort(out)
	if len(out) > maxListProblems {
		out = append(out[:maxListProblems], fmt.Sprintf("%d more tunnel list problems", len(out)-maxListProblems))
	}
	return out
}

// checkPaths notes each path entry that does not resolve plainly to a file: such an entry can
// never list a program.
func checkPaths(list List, resolve func(string) (Resolved, error), found notes) {
	for _, p := range list.paths() {
		if _, err := resolve(p); err != nil {
			found[list.problem(list.entries[p], unresolved(err))] = true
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
		found[list.problem(byName, "a running program of that name is not sealed (a regular file "+
			"owned by root with one link, not writable by group or others, on a mount without nosuid), "+
			"so it is not listed; name it by its path")] = true
	}
	return tcp, listed
}
