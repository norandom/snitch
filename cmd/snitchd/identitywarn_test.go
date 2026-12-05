package main

import (
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/norandom/snitch/internal/rules"
)

// onBtrfs makes the warning's mount table say that the filesystem holding path is a btrfs
// mounted at / and /home (plus extra rows), for the rest of the test.
func onBtrfs(t *testing.T, path, extra string) {
	t.Helper()
	key, err := rules.OSFS(func(string) {}).Identity(path)
	if err != nil {
		t.Fatal(err)
	}
	col := fmt.Sprintf("%d:%d", key.Dev>>20, key.Dev&(1<<20-1))
	tab := "30 1 " + col + " /@ / rw - btrfs /dev/x rw\n31 30 " + col + " /@home /home rw - btrfs /dev/x rw\n" + extra
	old := identityTable
	identityTable = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(tab)), nil }
	t.Cleanup(func() { identityTable = old })
}

// withoutDetection runs f with the detection replaced by one that finds nothing.
func withoutDetection(f func()) {
	old := exposuresOf
	exposuresOf = func(*rules.Resolved, func() (io.ReadCloser, error)) ([]rules.Exposure, string) { return nil, "" }
	defer func() { exposuresOf = old }()
	f()
}

func meRules(t *testing.T) string {
	return writeRules(t, "[[program]]\nname = \"me\"\npaths = [\""+selfExe(t)+"\"]\n\n"+
		"[[program]]\nname = \"ghost\"\npaths = [\"/nonexistent/ghost\"]\n\n"+
		"[[rule]]\nprogram = \"me\"\nto = \"1.1.1.1\"\nproto = \"tcp\"\nport = 443\nverdict = \"allow\"\n")
}

func TestCheckWarnsOnStderrAndKeepsExitAndStdout(t *testing.T) {
	p := meRules(t)
	onBtrfs(t, selfExe(t), "")
	code, out, errw := runCheckAs(t, 1000, "-rules", p)
	want := "snitchd check: warning: me: on btrfs at /, /home: another file can carry this program's identity ("
	if code != exitOK || !strings.Contains(errw, want) || !strings.Contains(errw, "snitchd check: warning: on these filesystems a local user of this host can make") {
		t.Fatalf("exit %d stderr %q: want exit 0 and the warning with its advice", code, errw)
	}
	var code0 int
	var out0, errw0 string
	withoutDetection(func() { code0, out0, errw0 = runCheckAs(t, 1000, "-rules", p) })
	if code0 != code || out0 != out || strings.Contains(errw0, "warning") {
		t.Fatalf("without the warning: exit %d stdout %q stderr %q; with it: exit %d stdout %q", code0, out0, errw0, code, out)
	}
}

func TestCheckInvalidFileExitIsUnchangedByTheWarning(t *testing.T) {
	p := writeRules(t, "[[program]]\nname = \"me\"\npaths = [\""+selfExe(t)+"\"]\n\n[[rule]]\nprogram = \"nobody\"\nto = \"1.1.1.1\"\nverdict = \"allow\"\n")
	onBtrfs(t, selfExe(t), "")
	code, _, _ := runCheckAs(t, 1000, "-rules", p)
	var code0 int
	withoutDetection(func() { code0, _, _ = runCheckAs(t, 1000, "-rules", p) })
	if code != 1 || code0 != 1 {
		t.Fatalf("an invalid file exits 1 either way, got %d with the warning, %d without", code, code0)
	}
}

func TestLoadRulesEntriesIdenticalWithAndWithoutTheWarning(t *testing.T) {
	p := meRules(t)
	onBtrfs(t, selfExe(t), "")
	with, err := loadRules(p, "", func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	var without *snapshot
	withoutDetection(func() { without, err = loadRules(p, "", func(string) {}) })
	if err != nil {
		t.Fatal(err)
	}
	if len(with.identity) == 0 || without.identity != nil {
		t.Fatalf("want the warning only with the detection: %q / %q", with.identity, without.identity)
	}
	if !reflect.DeepEqual(with.res.Programs, without.res.Programs) || !reflect.DeepEqual(with.ent, without.ent) ||
		!reflect.DeepEqual(with.res.Unresolved, without.res.Unresolved) || summary(with) != summary(without) {
		t.Fatal("the resolved identities, the entries or the summary differ with the warning")
	}
}

func TestIdentityWarningBoundsAndCounts(t *testing.T) {
	list := make([]rules.Exposure, 15)
	for i := range list {
		list[i] = rules.Exposure{Program: fmt.Sprintf("p%02d", i), FSType: "overlay", Mounts: []string{"/m"}, Why: "w"}
	}
	lines := exposureLines(list)
	if len(lines) != maxIdentityPrograms+2 || lines[maxIdentityPrograms] != "warning: 5 more programs not shown" {
		t.Fatalf("want %d program lines, a count line and the advice, got %q", maxIdentityPrograms, lines)
	}
	if !strings.Contains(lines[0], "another file may carry") || !strings.Contains(lines[len(lines)-1], "may be able to make") {
		t.Fatalf("only 'may' exposures: want 'may' wording, got %q", lines)
	}
}

func TestIdentityWarningCleansTheMountTable(t *testing.T) {
	lines := exposureLines([]rules.Exposure{{Program: "me", FSType: "btrfs", Mounts: []string{"/a\x1b[2Jb"}, Can: true, Why: "w"}})
	if strings.ContainsRune(lines[0], 0x1b) || !strings.Contains(lines[0], "/a·[2Jb") {
		t.Fatalf("want the escape replaced, got %q", lines[0])
	}
}

func TestIdentityWarningFailuresAreNotesOnly(t *testing.T) {
	old := exposuresOf
	defer func() { exposuresOf = old }()
	exposuresOf = func(*rules.Resolved, func() (io.ReadCloser, error)) ([]rules.Exposure, string) { panic("boom") }
	if got := identityWarning(&rules.Resolved{}); len(got) != 1 || !strings.HasPrefix(got[0], "identity check skipped") {
		t.Fatalf("a panic in the detection: want one note, got %q", got)
	}
	exposuresOf = func(*rules.Resolved, func() (io.ReadCloser, error)) ([]rules.Exposure, string) {
		return nil, "identity check skipped: mount table not read: denied"
	}
	if got := identityWarning(&rules.Resolved{}); len(got) != 1 || !strings.Contains(got[0], "denied") {
		t.Fatalf("an unreadable table: want one note, got %q", got)
	}
}

func TestAnnounceLogsTheWarningOncePerLoad(t *testing.T) {
	res := &rules.Resolved{File: &rules.File{}, Programs: map[rules.ExeKey]uint32{}, Names: map[uint32]string{}}
	a := &snapshot{res: res, identity: []string{"warning: x"}}
	b := &snapshot{res: res, identity: []string{"warning: x"}}
	c := &snapshot{res: res, identity: []string{"warning: y"}}
	var logged []string
	log := func(m string) { logged = append(logged, m) }
	announce(nil, a, true, 0, log)
	announce(a, b, false, 0, log) // a re-resolve, same warning: quiet
	announce(b, c, false, 0, log) // a re-resolve that changed it
	announce(c, c, true, 0, log)  // a full reload
	if !reflect.DeepEqual(logged, []string{"warning: x", "warning: y", "warning: y"}) {
		t.Fatalf("logged %q", logged)
	}
}

func TestReresolveRecomputesTheWarningOnlyWhenTheExecutablesChange(t *testing.T) {
	onBtrfs(t, selfExe(t), "")
	first, err := loadRules(meRules(t), "", func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	same := &snapshot{res: first.res, ent: first.ent, identity: []string{"kept"}}
	if got, err := reresolve(same, func(string) {}); err != nil || !reflect.DeepEqual(got.identity, []string{"kept"}) {
		t.Fatalf("unchanged executables: want the previous lines kept, got %q (%v)", got.identity, err)
	}
	moved := &snapshot{res: &rules.Resolved{File: first.res.File, Programs: map[rules.ExeKey]uint32{}}, identity: []string{"stale"}}
	if got, err := reresolve(moved, func(string) {}); err != nil || !reflect.DeepEqual(got.identity, first.identity) {
		t.Fatalf("changed executables: want the warning computed again, got %q (%v)", got.identity, err)
	}
}
