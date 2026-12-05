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
	exposuresOf = func(*rules.Resolved, func() (io.ReadCloser, error), func() bool) ([]rules.Exposure, string) {
		return nil, ""
	}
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
	if code != exitOK || !strings.Contains(errw, want) || !strings.Contains(errw, "snitchd check: warning: a local user who can write somewhere on these filesystems can make") {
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

func emptySnap() *snapshot {
	return &snapshot{res: &rules.Resolved{File: &rules.File{}, Programs: map[rules.ExeKey]uint32{}}}
}

// reloadOps runs a full reload of meRules over a recorder and returns the map operations and
// the log, with the detection as it is or stubbed.
func reloadOps(t *testing.T, p string, stub bool) (ops, logs []string) {
	t.Helper()
	rec := &recorder{}
	r, logp := newReloader(t, p, rec)
	r.st.publish(emptySnap())
	run := func() {
		if !r.reload(true) {
			t.Fatal("the reload failed")
		}
	}
	if stub {
		withoutDetection(run)
	} else {
		run()
	}
	return rec.log, *logp
}

func TestReloadMapOperationsIdenticalWithAndWithoutTheWarning(t *testing.T) {
	p := meRules(t)
	onBtrfs(t, selfExe(t), "")
	with, withLog := reloadOps(t, p, false)
	without, withoutLog := reloadOps(t, p, true)
	if !reflect.DeepEqual(with, without) || len(with) == 0 {
		t.Fatalf("map operations differ: %q / %q", with, without)
	}
	if !strings.Contains(strings.Join(withLog, "\n"), "warning: me: on btrfs") || len(withoutLog) != 0 {
		t.Fatalf("want the warning logged only with the detection: %q / %q", withLog, withoutLog)
	}
}

func TestReloadAppliesTheMapsBeforeTheDetectionRuns(t *testing.T) {
	rec := &recorder{}
	r, _ := newReloader(t, meRules(t), rec)
	r.st.publish(emptySnap())
	r.st.identity.detect = func(*rules.Resolved) []string {
		rec.log = append(rec.log, "detect")
		if len(r.st.current().res.Programs) == 0 {
			t.Error("the detection ran before the new snapshot was published")
		}
		return nil
	}
	r.reload(true)
	if n := len(rec.log); n < 2 || rec.log[n-1] != "detect" {
		t.Fatalf("want every map operation before the detection, got %q", rec.log)
	}
}

func TestIdentityWarningBoundsAndCounts(t *testing.T) {
	list := make([]rules.Exposure, 15)
	for i := range list {
		list[i] = rules.Exposure{Program: fmt.Sprintf("p%02d", i), FSType: "overlay", Mounts: []string{"/m"}, Why: "w"}
	}
	lines := exposureLines(list)
	if len(lines) != maxIdentityPrograms+2 || lines[maxIdentityPrograms] != "warning: 5 more entries (a program on one filesystem each) not shown" {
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
	exposuresOf = func(*rules.Resolved, func() (io.ReadCloser, error), func() bool) ([]rules.Exposure, string) {
		panic("boom")
	}
	if got := identityWarning(&rules.Resolved{}); len(got) != 1 || !strings.HasPrefix(got[0], "identity check skipped") || !strings.Contains(got[0], "boom") {
		t.Fatalf("a panic in the detection: want one note, got %q", got)
	}
	exposuresOf = func(*rules.Resolved, func() (io.ReadCloser, error), func() bool) ([]rules.Exposure, string) {
		return nil, "identity check skipped: mount table not read: denied"
	}
	if got := identityWarning(&rules.Resolved{}); len(got) != 1 || !strings.Contains(got[0], "denied") {
		t.Fatalf("an unreadable table: want one note, got %q", got)
	}
}

func TestIdentityWatchLogsOnlyChanges(t *testing.T) {
	res := &rules.Resolved{File: &rules.File{}, Programs: map[rules.ExeKey]uint32{}, Names: map[uint32]string{}}
	st := &state{}
	st.publish(&snapshot{res: res})
	var logged []string
	log := func(m string) { logged = append(logged, m) }
	steps := [][]string{{"warning: x"}, {"warning: x"}, {"warning: x", "warning: y"}, {"warning: x", "warning: y"}, nil, nil}
	for _, lines := range steps {
		st.identity.detect = func(*rules.Resolved) []string { return lines }
		st.identity.update(res, st.current, log)
	}
	want := []string{"warning: x", "warning: x", "warning: y", identityGone}
	if !reflect.DeepEqual(logged, want) {
		t.Fatalf("logged %q, want %q", logged, want)
	}
	if got := st.identity.current(); got != nil {
		t.Fatalf("current lines %q, want none", got)
	}
}

func TestIdentityWatchDropsAResultForAnOldSnapshot(t *testing.T) {
	old := &rules.Resolved{}
	st := &state{}
	st.publish(&snapshot{res: &rules.Resolved{}})
	st.identity.detect = func(*rules.Resolved) []string { return []string{"warning: stale"} }
	var logged []string
	st.identity.update(old, st.current, func(m string) { logged = append(logged, m) })
	if logged != nil || st.identity.current() != nil {
		t.Fatalf("a result for a replaced snapshot was kept: %q", logged)
	}
}

func TestIdentityWarningStopsAtItsBudget(t *testing.T) {
	old := identityBudget
	identityBudget = 0
	defer func() { identityBudget = old }()
	onBtrfs(t, selfExe(t), strings.Repeat("32 30 0:22 / /proc rw - proc proc rw\n", 5000))
	res, err := rules.Resolve(&rules.File{Programs: []rules.Program{{ID: 1, Name: "me", Paths: []string{selfExe(t)}}}}, rules.OSFS(func(string) {}))
	if err != nil {
		t.Fatal(err)
	}
	if got := identityWarning(res); len(got) != 1 || !strings.Contains(got[0], "time budget") {
		t.Fatalf("want one budget note, got %q", got)
	}
}
