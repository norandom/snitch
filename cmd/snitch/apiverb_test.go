// apiverb_test.go: the `api` verb end to end against the stand-in daemon (requirement 12.2),
// plus the verb's own two pins (it passes lines through; its root-peer refusal is worded as
// the one in internal/verbs). They live here because pins_test.go sits at the file cap; the
// verb's other ends (an unexpected answer id, a signal, the signal wiring) are in
// apiverb_end_test.go.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/client/clienttest"
)

// apiTestDeps: real sockets, a peer seen as root, and a deadline short enough for a silent
// daemon (the tests run as another user).
var apiTestDeps = apiDeps{dial: dialUnix, peer: func(net.Conn) (uint32, bool) { return 0, true },
	timeout: 300 * time.Millisecond}

// apiRun calls the verb with the test's seams.
func apiRun(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut strings.Builder
	code := runAPIWith(context.Background(), apiTestDeps, args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

// apiLine is what the tests read from a printed line.
type apiLine struct {
	Type    string          `json:"type"`
	Id      int             `json:"id"`
	Ok      bool            `json:"ok"`
	Error   string          `json:"error"`
	Program string          `json:"program"`
	Status  json.RawMessage `json:"status"`
}

// printed decodes every printed line and fails unless each is one JSON object.
func printed(t *testing.T, out string) []apiLine {
	t.Helper()
	var lines []apiLine
	for _, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		var e apiLine
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatalf("printed line %q is not JSON: %v", l, err)
		}
		lines = append(lines, e)
	}
	return lines
}

// wantAnswers fails unless the verb exited 0, said nothing on stderr and printed exactly
// these answers, in order, each spelled type:id (reply:3 error:0 ...).
func wantAnswers(t *testing.T, code int, out, errOut, want string) []apiLine {
	t.Helper()
	var parts []string
	got := printed(t, out)
	for _, l := range got {
		parts = append(parts, fmt.Sprintf("%s:%d", l.Type, l.Id))
	}
	if s := strings.Join(parts, " "); code != 0 || errOut != "" || s != want {
		t.Fatalf("code=%d answers=%q err=%q (want %s)", code, s, errOut, want)
	}
	return got
}

// The task's first done-when, through the whole command line: a status request prints one
// reply line and exits 0.
func TestAPIStatusPrintsOneReplyLine(t *testing.T) {
	orig := apiLive.peer
	apiLive.peer = apiTestDeps.peer
	t.Cleanup(func() { apiLive.peer = orig })
	s := clienttest.Start(t, clienttest.Options{Operator: uint32(os.Getuid())})
	code, out, errOut := run("api", "--api="+s.Path(), `{"type":"status","id":1}`)
	got := wantAnswers(t, code, out, errOut, "reply:1")
	if l := got[0]; !l.Ok || len(l.Status) == 0 || strings.Count(out, "\n") != 1 {
		t.Fatalf("reply = %+v (stdout %q)", l, out)
	}
}

// Argument lines go verbatim and in order (a flag may follow them, as for the other verbs)
// and standard input gives one request per line, blank lines skipped; a line that is not
// JSON is answered with id 0: one answer per line, then exit 0. So is a line over the
// daemon's limit, which it discards unread (examples/api.md, Limits and timing): the verb
// must count that as the line's answer instead of waiting.
func TestAPIRequestLinesFromArgumentsAndStdin(t *testing.T) {
	s := clienttest.Start(t, clienttest.Options{Operator: uint32(os.Getuid())})
	code, out, errOut := apiRun(t, "", `{"type":"status","id":3}`, "--api="+s.Path(), "not json",
		`{"type":"snapshot","id":2,"window":"5m"}`)
	got := wantAnswers(t, code, out, errOut, "reply:3 error:0 error:2")
	if e := got[2]; !strings.Contains(e.Error, "unknown window 5m") {
		t.Fatalf("third line = %+v", e)
	}
	code, out, errOut = apiRun(t, "\n{\"type\":\"status\",\"id\":1}\n\n \n{\"type\":\"status\",\"id\":2}\n", "-api", s.Path())
	wantAnswers(t, code, out, errOut, "reply:1 reply:2")
	long := `{"type":"status","id":5,"note":"` + strings.Repeat("x", api.LineLimit) + `"}`
	code, out, errOut = apiRun(t, "", "-api", s.Path(), long)
	got = wantAnswers(t, code, out, errOut, "error:0")
	if e := got[0]; !strings.Contains(e.Error, "line longer than") {
		t.Fatalf("overlong line's answer = %+v", e)
	}
}

// followRun is the verb with -follow on a subscribe, running in the background with its
// stdout on a pipe the test reads line by line.
type followRun struct {
	file   *os.File
	r      *api.LineReader
	end    chan struct{} // closed once code and errOut hold the verb's end
	code   int
	errOut strings.Builder
	cancel context.CancelFunc
}

// startFollow runs the verb with -follow through runAPIWith with the test's seams; f.cancel
// is the context's.
func startFollow(t *testing.T, path string) *followRun {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	args := []string{"-api", path, "-follow", `{"type":"subscribe","id":1}`}
	f := startFollowWith(t, func(out, errw io.Writer) int {
		return runAPIWith(ctx, apiTestDeps, args, strings.NewReader(""), out, errw)
	})
	f.cancel = cancel
	return f
}

// nextLine reads one line the verb printed, failing after a short wait.
func (f *followRun) nextLine(t *testing.T) apiLine {
	t.Helper()
	_ = f.file.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := f.r.ReadLine()
	if err != nil {
		t.Fatalf("reading the verb's output: %v", err)
	}
	return printed(t, string(line))[0]
}

// awaitEnd waits for the verb to end and returns its exit code.
func (f *followRun) awaitEnd(t *testing.T) int {
	t.Helper()
	select {
	case <-f.end:
		return f.code
	case <-time.After(3 * time.Second):
		t.Fatal("the verb did not end in time")
		return 0
	}
}

// The task's second done-when: with -follow a subscribe prints the event the stand-in emits
// while the verb runs, and the verb ends with exit 0 only once its context is cancelled;
// when the daemon closes the connection it ends with exit 1 instead.
func TestAPIFollowPrintsPushedLinesUntilCancelled(t *testing.T) {
	s := clienttest.Start(t, clienttest.Options{Operator: uint32(os.Getuid())})
	f := startFollow(t, s.Path())
	mustDo(t, s.Do("event curl /usr/bin/curl 1.1.1.1 443 tcp deny-default"))
	var l apiLine
	for l = f.nextLine(t); l.Type != "event"; l = f.nextLine(t) { // a summary may precede it
	}
	if l.Program != "curl" {
		t.Fatalf("event = %+v", l)
	}
	select {
	case <-f.end:
		t.Fatalf("follow ended unasked: code %d err %q", f.code, f.errOut.String())
	case <-time.After(150 * time.Millisecond):
	}
	f.cancel()
	if code := f.awaitEnd(t); code != 0 || f.errOut.String() != "" {
		t.Fatalf("cancelled follow: code %d err %q", code, f.errOut.String())
	}
	f = startFollow(t, s.Path())
	mustDo(t, s.Restart())
	if code := f.awaitEnd(t); code != exitFail || !strings.Contains(f.errOut.String(), "daemon closed the connection") {
		t.Fatalf("closed follow: code %d err %q", code, f.errOut.String())
	}
}

// mustDo runs a stand-in command, or fails the test.
func mustDo(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Exit 1 when the daemon is down: unreachable, or silent past the deadline.
func TestAPIDaemonDownExitsOne(t *testing.T) {
	dead := filepath.Join(t.TempDir(), "missing.sock")
	code, out, errOut := apiRun(t, "", "-api", dead, `{"type":"status","id":1}`)
	if code != exitFail || out != "" || !strings.Contains(errOut, "cannot reach the daemon: dial unix "+dead+": ") {
		t.Fatalf("dead: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = apiRun(t, "", "-api", listenSilentUnix(t), `{"type":"status","id":1}`)
	if code != exitFail || out != "" || !strings.Contains(errOut, "snitch api: daemon does not answer: 1 request(s) unanswered") {
		t.Fatalf("silent: code=%d out=%q err=%q", code, out, errOut)
	}
}

// The socket check comes first: a peer that is not root ends the verb with exit 1 before the
// daemon's side of the connection has seen a byte.
func TestAPIRefusesForeignSocketBeforeWriting(t *testing.T) {
	client, daemon := net.Pipe()
	defer daemon.Close()
	deps := apiTestDeps
	deps.dial = func(context.Context, string) (net.Conn, error) { return client, nil }
	deps.peer = func(net.Conn) (uint32, bool) { return 4242, true }
	var out, errOut strings.Builder
	code := runAPIWith(context.Background(), deps, []string{`{"type":"status","id":1}`}, strings.NewReader(""), &out, &errOut)
	if code != exitFail || out.String() != "" || !strings.Contains(errOut.String(), "socket belongs to uid 4242, not root") {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	_ = daemon.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, err := io.ReadFull(daemon, make([]byte, 1)); err == nil {
		t.Fatalf("the daemon's side received %d byte(s) before the refusal", n)
	}
}

// Usage errors exit 2 before anything is dialled: the dead socket would give exit 1.
func TestAPIUsageErrorsExitTwo(t *testing.T) {
	dead := filepath.Join(t.TempDir(), "missing.sock")
	for _, tc := range []struct {
		name, in, want string
		args           []string
	}{
		{"no request", "", "wants request lines", []string{"-api", dead}},
		{"blank input", "\n \n", "wants request lines", []string{"-api", dead}},
		{"api without value", "", "-api wants", []string{"-api"}},
		{"unknown flag", "", `unknown argument "-bogus"`, []string{"-api", dead, "-bogus"}},
		{"follow with value", "", `unknown argument "-follow=1"`, []string{"-api", dead, "-follow=1"}},
		{"newline in a line", "", "request line 1 contains a newline", []string{"-api", dead, "{\n}"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := apiRun(t, tc.in, tc.args...)
			if code != exitUsage || out != "" || !strings.Contains(errOut, tc.want) || !strings.HasSuffix(errOut, apiUsage+"\n") {
				t.Fatalf("want exit 2 and %q: got %d %q %q", tc.want, code, out, errOut)
			}
		})
	}
}

// TestAPIPinPassesLinesThrough is stricter than pins_test.go's package allowlist, which the
// typed verbs need: the api verb names no request type and builds no JSON, so it can send
// only what it was given. The needles carry no parenthesis or brace: a method value
// (`f := api.Encode`) must not slip past.
func TestAPIPinPassesLinesThrough(t *testing.T) {
	bans := []string{"json.Marshal", "json.NewEncoder", "api.Encode", "api.Request", "api.Error"}
	for _, typ := range daemonRequests {
		bans = append(bans, `"`+typ+`"`)
	}
	apiSrc, _ := apiPinFiles(t)
	for i, line := range apiSrc.lines {
		for _, b := range bans {
			if strings.Contains(line, b) {
				t.Fatalf("apiverb.go:%d names %q: the api verb passes lines through", i+1, b)
			}
		}
	}
}

// TestAPIPinAgreesWithVerbsOnTheRootPeer: the refusal apiverb.go repeats (the one in
// internal/verbs is unexported) is worded as verbs.Ask's, so both verbs refuse alike.
func TestAPIPinAgreesWithVerbsOnTheRootPeer(t *testing.T) {
	const refusal = `return fmt.Errorf("socket belongs to uid %d, not root", uid)`
	apiFile, verbsFile := apiPinFiles(t)
	if !lineContains(apiFile.lines, refusal) || !lineContains(verbsFile.lines, refusal) {
		t.Fatal("apiverb.go's root-peer refusal is no longer worded as verbs.Ask's")
	}
}

// apiPinFiles are apiverb.go and internal/verbs/oneshot.go as the pin scan read them.
func apiPinFiles(t *testing.T) (apiFile, verbsFile pinFile) {
	t.Helper()
	for _, f := range pinSources(t) {
		switch {
		case f.pkg == module+"/cmd/snitch" && f.name == "apiverb.go":
			apiFile = f
		case f.pkg == module+"/internal/verbs" && f.name == "oneshot.go":
			verbsFile = f
		}
	}
	if apiFile.name == "" || verbsFile.name == "" {
		t.Fatal("the pin scan did not read apiverb.go and internal/verbs/oneshot.go")
	}
	return apiFile, verbsFile
}
