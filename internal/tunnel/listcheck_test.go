package tunnel

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	symlinkProblem  = "the path goes through a symlink, so it never lists a program; name the path without symlinks"
	absentProblem   = "no file at the path, so it lists no program"
	otherProblem    = "the path does not resolve to a regular file, so it lists no program"
	unsealedProblem = "a running program of that name is not sealed (a regular file owned by root " +
		"with one link, not writable by group or others, on a mount without nosuid), so it is not listed; name it by its path"
)

// listProblems scans an empty table against list with resolve and returns the facts' problems.
func listProblems(list string, resolve func(string) (Resolved, error)) []string {
	src := Sources{Table: func() ([]Process, error) { return nil, nil },
		Identity: func(Process) (Exe, error) { return Exe{}, nil }, Resolve: resolve}
	return Scan(src, ParseList([]byte(list))).Facts().Problems
}

// TestPathEntriesThatNeverMatch: a path entry through a symlink, without a file, or not a regular
// file is a problem naming its line, without quoting the path, the same on every scan.
func TestPathEntriesThatNeverMatch(t *testing.T) {
	resolve := func(p string) (Resolved, error) {
		switch p {
		case "/bin/python3.14":
			return Resolved{}, &fs.PathError{Op: "openat2", Path: p, Err: syscall.ELOOP}
		case "/opt/none":
			return Resolved{}, &fs.PathError{Op: "openat2", Path: p, Err: syscall.ENOENT}
		case "/usr/bin/python3.14":
			return Resolved{Exe: Exe{Ino: 1}}, nil
		}
		return Resolved{}, errors.New("/proc/self/fd/7: not a regular file")
	}
	list := "openvpn\n/bin/python3.14\n/opt/none\n/usr/bin/python3.14\n/etc\n"
	want := []string{
		"tunnel list line 2: " + symlinkProblem,
		"tunnel list line 3: " + absentProblem,
		"tunnel list line 5: " + otherProblem,
	}
	got := listProblems(list, resolve)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("problems\n%q\nwant\n%q", got, want)
	}
	if again := listProblems(list, resolve); !slices.Equal(again, got) {
		t.Errorf("a second scan said %q, the first %q", again, got)
	}
	for _, p := range got {
		if strings.Contains(p, "python") || strings.Contains(p, "/opt") || strings.Contains(p, "/proc") {
			t.Errorf("a problem quotes a path: %q", p)
		}
	}
}

// TestPathEntryThroughARealSymlink: the real resolver gives the symlink problem.
func TestPathEntryThroughARealSymlink(t *testing.T) {
	dir := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(dir, "usr", "bin"), 0o755))
	must(t, os.WriteFile(filepath.Join(dir, "usr", "bin", "python3"), []byte("#!"), 0o755))
	must(t, os.Symlink(filepath.Join(dir, "usr", "bin"), filepath.Join(dir, "bin")))
	got := listProblems(filepath.Join(dir, "bin", "python3")+"\n"+filepath.Join(dir, "usr", "bin", "python3")+"\n",
		ResolvePlain(statIdentity))
	if want := "tunnel list line 1: " + symlinkProblem; len(got) != 1 || got[0] != want {
		t.Errorf("problems %q, want %q", got, want)
	}
}

// TestListProblemsAreCapped: more than maxListProblems scan problems keep the first ones in
// order and count the rest.
func TestListProblemsAreCapped(t *testing.T) {
	var b strings.Builder
	for i := range maxListProblems + 3 {
		fmt.Fprintf(&b, "/opt/none%d\n", i)
	}
	absent := func(string) (Resolved, error) { return Resolved{}, fs.ErrNotExist }
	got := listProblems(b.String(), absent)
	if len(got) != maxListProblems+1 || got[maxListProblems] != "3 more tunnel list problems" {
		t.Errorf("problems %q", got)
	}
}

// TestUnsealedNameMatchIsAProblem: a running program that matched a name entry but is not sealed
// is one problem however many processes run it; a sealed one is none.
func TestUnsealedNameMatchIsAProblem(t *testing.T) {
	key := Exe{Ino: 42}
	procs := []Process{{Pid: 1, Path: "/usr/bin/perl"}, {Pid: 2, Path: "/usr/bin/perl"}}
	scan := func(seal bool) []string {
		src := Sources{Table: func() ([]Process, error) { return procs, nil },
			Identity: func(Process) (Exe, error) { return key, nil },
			Resolve:  func(string) (Resolved, error) { return Resolved{Exe: key, Sealed: seal}, nil }}
		return Scan(src, ParseList([]byte("# x\nperl tcp\n"))).Facts().Problems
	}
	want := "tunnel list line 2: a running program of that name is not sealed (a regular file owned by root " +
		"with one link, not writable by group or others, on a mount without nosuid), so it is not listed; name it by its path"
	if got := scan(false); len(got) != 1 || got[0] != want {
		t.Errorf("problems %q, want %q", got, want)
	}
	if got := scan(true); len(got) != 0 {
		t.Errorf("a sealed match: problems %q", got)
	}
}

// TestLoadedListNamesItsFile: scan problems of a loaded list name the list's file.
func TestLoadedListNamesItsFile(t *testing.T) {
	l := LoadList("/etc/snitch/tunnels", openFake("/opt/none\n", 0o644, 0))
	src := Sources{Table: func() ([]Process, error) { return nil, nil }, Identity: func(Process) (Exe, error) { return Exe{}, nil },
		Resolve: func(string) (Resolved, error) { return Resolved{}, fs.ErrNotExist }}
	got := Scan(src, l).Facts().Problems
	if want := "tunnel list /etc/snitch/tunnels: line 1: " + absentProblem; len(got) != 1 || got[0] != want {
		t.Errorf("problems %q, want %q", got, want)
	}
}

// TestEntryBoundMakesThePartial: more than maxEntries entries in the proc root make the read
// partial.
func TestEntryBoundMakesThePartial(t *testing.T) {
	root := t.TempDir()
	for i := range maxEntries + 1 {
		f, err := os.Create(filepath.Join(root, fmt.Sprintf("x%d", i)))
		must(t, err)
		must(t, f.Close())
	}
	calls := 0
	_, err := ProcTable(ProcReader{Root: root, Open: fakeOpen(nil, &calls), Now: time.Now})()
	if !errors.Is(err, ErrPartial) || !strings.Contains(err.Error(), "more than 65536 entries") {
		t.Errorf("err %v, want a partial read at the entry bound", err)
	}
}

// TestRepeatedEntryKeepsItsFirstLine: an entry named twice is reported at its first line, and the
// tcp of either line holds.
func TestRepeatedEntryKeepsItsFirstLine(t *testing.T) {
	absent := func(string) (Resolved, error) { return Resolved{}, fs.ErrNotExist }
	if got := listProblems("/opt/a\n/opt/a tcp\n", absent); len(got) != 1 || got[0] != "tunnel list line 1: "+absentProblem {
		t.Errorf("problems %q", got)
	}
	if e := ParseList([]byte("/opt/a\n/opt/a tcp\n")).entries["/opt/a"]; e.line != 1 || !e.tcp {
		t.Errorf("entry %+v, want line 1 with tcp", e)
	}
}

// TestListProblemsInLineOrder: problems are in the order of their lines, as numbers.
func TestListProblemsInLineOrder(t *testing.T) {
	absent := func(string) (Resolved, error) { return Resolved{}, fs.ErrNotExist }
	list := "#\n/opt/two\n" + strings.Repeat("#\n", 7) + "/opt/ten\n"
	want := []string{"tunnel list line 2: " + absentProblem, "tunnel list line 10: " + absentProblem}
	if got := listProblems(list, absent); !slices.Equal(got, want) {
		t.Errorf("problems\n%q\nwant\n%q", got, want)
	}
}

// TestObservationsCannotHideConfiguration: problems of the list (a path that never lists a
// program) come before observations of running programs (an unsealed program of a listed name),
// each in line order, so the cap counts observations first: running unsealed programs of listed
// names cannot push a configuration problem out of the shown lines.
func TestObservationsCannotHideConfiguration(t *testing.T) {
	var list strings.Builder
	var procs []Process
	for i := range maxListProblems {
		fmt.Fprintf(&list, "prog%d\n", i)
		procs = append(procs, Process{Pid: uint32(i + 1), Path: fmt.Sprintf("/home/u/prog%d", i)})
	}
	list.WriteString("/opt/none\n/opt/link\n")
	src := Sources{Table: func() ([]Process, error) { return procs, nil },
		Identity: func(Process) (Exe, error) { return Exe{Ino: 7}, nil },
		Resolve: func(p string) (Resolved, error) {
			switch p {
			case "/opt/none":
				return Resolved{}, fs.ErrNotExist
			case "/opt/link":
				return Resolved{}, syscall.ELOOP
			}
			return Resolved{Exe: Exe{Ino: 7}}, nil
		}}
	got := Scan(src, ParseList([]byte(list.String()))).Facts().Problems
	want := []string{"tunnel list line 9: " + absentProblem, "tunnel list line 10: " + symlinkProblem}
	for i := range maxListProblems - 2 {
		want = append(want, fmt.Sprintf("tunnel list line %d: %s", i+1, unsealedProblem))
	}
	want = append(want, "2 more tunnel list problems")
	if !slices.Equal(got, want) {
		t.Errorf("problems\n%q\nwant\n%q", got, want)
	}
}
