package tunnel

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParseList(t *testing.T) {
	l := ParseList([]byte("# tunnels\n\nopenvpn tcp\r\n/opt/vpn/bin/client\n  nebula  \nopenvpn\n" +
		"a b c\nx udp\nrel/path\n/opt/../etc/x\nbad\x1bname\n/opt/vpn/bin/client tcp\n"))
	want := map[string]bool{"openvpn": true, "/opt/vpn/bin/client": true, "nebula": false}
	if len(l.entries) != len(want) {
		t.Errorf("entries %v, want %v", l.entries, want)
	}
	for k, v := range want {
		if got, ok := l.entries[k]; !ok || got.tcp != v {
			t.Errorf("entry %q: %v %v, want tcp=%v", k, got, ok, v)
		}
	}
	wantProblems := []string{
		"line 7 ignored: expected a name or an absolute path, optionally followed by tcp",
		"line 8 ignored: expected a name or an absolute path, optionally followed by tcp",
		"line 9 ignored: not a program name or a clean absolute path",
		"line 10 ignored: not a program name or a clean absolute path",
		"line 11 ignored: not a program name or a clean absolute path",
	}
	if strings.Join(l.Problems, "|") != strings.Join(wantProblems, "|") {
		t.Errorf("problems\n%q\nwant\n%q", l.Problems, wantProblems)
	}
	for _, p := range l.Problems {
		if strings.Contains(p, "\x1b") || strings.Contains(p, "rel/path") {
			t.Errorf("a problem quotes the file: %q", p)
		}
	}
}

func TestParseListBounds(t *testing.T) {
	if l := ParseList(make([]byte, maxListBytes+1)); len(l.entries) != 0 || len(l.Problems) != 1 {
		t.Errorf("an oversized list: %d entries, problems %q", len(l.entries), l.Problems)
	}
	var b strings.Builder
	for i := range maxListEntries + 20 {
		b.WriteString("p" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + string(rune('a'+i/26)) + "\n")
	}
	l := ParseList([]byte(b.String()))
	if len(l.entries) != maxListEntries {
		t.Errorf("%d entries, want the bound %d", len(l.entries), maxListEntries)
	}
	if len(l.Problems) != maxListProblems+1 || l.Problems[maxListProblems] != "12 more lines ignored" {
		t.Errorf("problems %q", l.Problems)
	}
}

func TestListMatch(t *testing.T) {
	l := ParseList([]byte("openvpn\n/usr/sbin/openvpn tcp\n"))
	if tcp, ok := l.match("/usr/sbin/openvpn"); !ok || !tcp {
		t.Errorf("by path: tcp %v listed %v", tcp, ok)
	}
	if tcp, ok := l.match("/usr/local/sbin/openvpn"); !ok || tcp {
		t.Errorf("by name: tcp %v listed %v", tcp, ok)
	}
	if _, ok := l.match("/usr/sbin/openvpn (deleted)"); ok {
		t.Error("a deleted executable matched by name")
	}
	if _, ok := (List{}).match("/usr/sbin/openvpn"); ok {
		t.Error("the zero list names a program")
	}
}

// fakeFile is an opened list with the owner and mode a test gives it.
type fakeFile struct {
	*strings.Reader
	info fakeInfo
}

func (f fakeFile) Stat() (fs.FileInfo, error) { return f.info, nil }
func (f fakeFile) Close() error               { return nil }

type fakeInfo struct {
	mode fs.FileMode
	uid  uint32
}

func (i fakeInfo) Name() string       { return "tunnels" }
func (i fakeInfo) Size() int64        { return 0 }
func (i fakeInfo) Mode() fs.FileMode  { return i.mode }
func (i fakeInfo) ModTime() time.Time { return time.Time{} }
func (i fakeInfo) IsDir() bool        { return i.mode.IsDir() }
func (i fakeInfo) Sys() any           { return &syscall.Stat_t{Uid: i.uid} }

func openFake(text string, mode fs.FileMode, uid uint32) func(string) (fs.File, error) {
	return func(string) (fs.File, error) {
		return fakeFile{Reader: strings.NewReader(text), info: fakeInfo{mode: mode, uid: uid}}, nil
	}
}

func TestLoadListOwnershipRule(t *testing.T) {
	const path = "/etc/snitch/tunnels"
	cases := []struct {
		what    string
		open    func(string) (fs.File, error)
		entries int
		problem string
	}{
		{"root 0644", openFake("openvpn\nbad/x y\n", 0o644, 0), 1,
			"tunnel list /etc/snitch/tunnels: line 2 ignored: expected a name or an absolute path, optionally followed by tcp"},
		{"owned by a user", openFake("openvpn\n", 0o644, 1000), 0, "tunnel list /etc/snitch/tunnels ignored: not owned by root"},
		{"group writable", openFake("openvpn\n", 0o664, 0), 0, "tunnel list /etc/snitch/tunnels ignored: mode 0664 is writable by group or others"},
		{"a directory", openFake("", fs.ModeDir|0o755, 0), 0, "tunnel list /etc/snitch/tunnels ignored: not a regular file"},
		{"missing", func(string) (fs.File, error) { return nil, fs.ErrNotExist }, 0, ""},
		{"unreadable", func(string) (fs.File, error) { return nil, errors.New("permission denied") }, 0,
			"tunnel list /etc/snitch/tunnels ignored: permission denied"},
		{"oversized", openFake(strings.Repeat("x\n", maxListBytes), 0o600, 0), 0,
			"tunnel list /etc/snitch/tunnels: ignored: larger than 65536 bytes"},
	}
	for _, c := range cases {
		l := LoadList(path, c.open)
		got := strings.Join(l.Problems, "|")
		if len(l.entries) != c.entries || got != c.problem {
			t.Errorf("%s: %d entries, problems %q; want %d, %q", c.what, len(l.entries), got, c.entries, c.problem)
		}
	}
}

// TestOpenListRealFiles runs the real open: a file of this test's user is not root's, and a
// FIFO is refused by its stat without blocking the open.
func TestOpenListRealFiles(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the ownership case needs a user other than root")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "tunnels")
	must(t, os.WriteFile(file, []byte("openvpn\n"), 0o644))
	if p := LoadList(file, OpenList).Problems; len(p) != 1 || !strings.HasSuffix(p[0], "ignored: not owned by root") {
		t.Errorf("a user's file: %q", p)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Skipf("no FIFO here: %v", err)
	}
	if p := LoadList(fifo, OpenList).Problems; len(p) != 1 || !strings.HasSuffix(p[0], "ignored: not a regular file") {
		t.Errorf("a FIFO: %q", p)
	}
	if l := LoadList(filepath.Join(dir, "absent"), OpenList); len(l.Problems) != 0 || len(l.entries) != 0 {
		t.Errorf("a missing list: %+v", l)
	}
}
