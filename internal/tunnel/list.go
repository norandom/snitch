// list.go: the operator's list of further tunnel programs (requirement 7.5; design
// "internal/tunnel": /etc/snitch/tunnels). One program per line, by the base name of its
// executable or by its absolute path, optionally followed by " tcp" to make its TCP flows to a
// peer transport as well (OpenVPN over TCP). Blank lines and lines starting with '#' say
// nothing. The file is taken under the operator file's rule (cmd/snitchd operatorFileProblem):
// a regular file owned by root that neither group nor others can write; any other file is
// ignored with one problem.
//
// Fail-safe implications: none on kernel egress. The list can only add carriers, and so only
// move a carrier's flows from ordinary to transport in the totals; no verdict reads it. A name
// entry matches any executable of that base name, so it is weaker than a path entry; either
// kind matches only when the process's exe path is its executable in the daemon's mount
// namespace (Scan), and then for every user who runs that executable. Doubt
// drops evidence: a file that is missing, loose, unreadable or larger than maxListBytes
// lists nothing, and a line that does not parse lists nothing.
package tunnel

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/norandom/snitch/internal/contract"
)

const (
	maxListBytes    = 64 << 10 // the largest list file read
	maxListEntries  = 256      // the most programs one list names
	maxListProblems = 8        // problems kept per list; the rest are counted in one more line
	maxName         = 255      // the kernel's NAME_MAX
)

// List is a parsed operator list. The zero List names nothing.
type List struct {
	entries  map[string]entry // an absolute path or a base name -> how the list names it
	source   string           // the file LoadList read, for Scan's problems ("" from ParseList)
	Problems []string         // why the file or a line was ignored; never quotes the file's text
}

// entry is one way the list names a path: whether it does, whether its TCP flows are transport
// too, and the line that named it first (problems name lines, not the file's text).
type entry struct {
	ok   bool
	tcp  bool
	line int
}

// lookup is how the list names the executable at path: by the path and by its base name.
func (l List) lookup(path string) (byPath, byName entry) {
	return l.entries[path], l.entries[filepath.Base(path)]
}

// paths are the list's path entries in line order.
func (l List) paths() []string {
	var out []string
	for k := range l.entries {
		if strings.HasPrefix(k, "/") {
			out = append(out, k)
		}
	}
	slices.SortFunc(out, func(a, b string) int { return l.entries[a].line - l.entries[b].line })
	return out
}

// problem is a problem of the list found at scan time, naming the entry's line.
func (l List) problem(e entry, why string) string {
	where := "tunnel list"
	if l.source != "" {
		where += " " + l.source + ":"
	}
	return fmt.Sprintf("%s line %d: %s", where, e.line, why)
}

// match reports whether the list names the executable at path at all, by path or by base name,
// and whether either of those entries says tcp. Scan then checks the file (listedAs).
func (l List) match(path string) (tcp, listed bool) {
	byPath, byName := l.lookup(path)
	return (byPath.ok && byPath.tcp) || (byName.ok && byName.tcp), byPath.ok || byName.ok
}

// OpenList is the real open for LoadList: read only and non-blocking, so a FIFO put in the
// list's place cannot stall the daemon before its stat rejects it.
func OpenList(path string) (fs.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
}

// LoadList reads the list at path through open. A missing file is an empty list without a
// problem. The stat is of the opened file, so the file judged is the file read.
func LoadList(path string, open func(string) (fs.File, error)) List {
	contract.Require(path != "" && open != nil, "tunnel.LoadList: incomplete arguments")
	f, err := open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return List{}
	}
	if err != nil {
		return ignoredList(path, err.Error())
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return ignoredList(path, err.Error())
	}
	if why := fileProblem(info); why != "" {
		return ignoredList(path, why)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxListBytes+1))
	if err != nil {
		return ignoredList(path, err.Error())
	}
	l := ParseList(b)
	l.source = path
	for i, p := range l.Problems {
		l.Problems[i] = fmt.Sprintf("tunnel list %s: %s", path, p)
	}
	return l
}

func ignoredList(path, why string) List {
	return List{Problems: []string{fmt.Sprintf("tunnel list %s ignored: %s", path, why)}}
}

// fileProblem is why a file cannot be the list ("" when it can): the rule and the wording of
// the daemon's operatorFileProblem, so a mode cannot add a carrier.
func fileProblem(info fs.FileInfo) string {
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !info.Mode().IsRegular():
		return "not a regular file"
	case !ok || st.Uid != 0:
		return "not owned by root"
	case info.Mode().Perm()&0o022 != 0:
		return fmt.Sprintf("mode %04o is writable by group or others", info.Mode().Perm())
	}
	return ""
}

// ParseList parses the list's text. More than maxListBytes is ignored as a whole. A line that
// does not parse is ignored; the first maxListProblems such lines get a problem naming their
// number each, and the rest one problem that counts them.
func ParseList(b []byte) List {
	l := List{entries: map[string]entry{}}
	if len(b) > maxListBytes {
		l.Problems = []string{fmt.Sprintf("ignored: larger than %d bytes", maxListBytes)}
		return l
	}
	ignored := 0
	for i, line := range strings.Split(string(b), "\n") {
		why := l.addLine(line, i+1)
		if why == "" {
			continue
		}
		if ignored++; ignored <= maxListProblems {
			l.Problems = append(l.Problems, fmt.Sprintf("line %d ignored: %s", i+1, why))
		}
	}
	if ignored > maxListProblems {
		l.Problems = append(l.Problems, fmt.Sprintf("%d more lines ignored", ignored-maxListProblems))
	}
	return l
}

// addLine adds the entry of line n and returns why it was ignored ("" when it was not).
func (l *List) addLine(line string, n int) string {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return ""
	}
	f := strings.Fields(line)
	tcp := len(f) == 2 && f[1] == "tcp"
	if why := entryProblem(f, tcp); why != "" {
		return why
	}
	e := l.entries[f[0]]
	if !e.ok && len(l.entries) >= maxListEntries {
		return fmt.Sprintf("more than %d programs", maxListEntries)
	}
	if !e.ok {
		e = entry{ok: true, line: n}
	}
	e.tcp = e.tcp || tcp
	l.entries[f[0]] = e
	return ""
}

// entryProblem is why a line's fields are no entry ("" when they are one).
func entryProblem(f []string, tcp bool) string {
	if len(f) != 1 && !tcp {
		return "expected a name or an absolute path, optionally followed by tcp"
	}
	if !validName(f[0]) && !validPath(f[0]) {
		return "not a program name or a clean absolute path"
	}
	return ""
}

// validName is a base name of an executable: 1 to NAME_MAX bytes, no '/', not "." or "..",
// and text clean leaves unchanged.
func validName(s string) bool {
	return len(s) > 0 && len(s) <= maxName && s != "." && s != ".." && !strings.Contains(s, "/") && safe(s)
}
