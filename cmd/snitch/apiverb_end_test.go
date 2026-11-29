// apiverb_end_test.go: the ways the `api` verb ends besides the happy one (requirement
// 12.2): an answer with an id the verb did not expect, a signal before every request has its
// answer, and the signal wiring runAPI installs for a follow. A sibling of apiverb_test.go,
// which sits at the file cap; startFollowWith is the follow runner both use.
package main

import (
	"context"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/client/clienttest"
	"github.com/norandom/snitch/internal/contract"
	"github.com/norandom/snitch/internal/contract/contracttest"
)

// startFollowWith runs the verb in the background through run (which supplies the arguments
// and the wiring under test), its stdout on a pipe the test reads line by line, and returns
// once the subscribe's reply has been printed.
func startFollowWith(t *testing.T, run func(stdout, stderr io.Writer) int) *followRun {
	t.Helper()
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	f := &followRun{file: pr, r: api.NewReplyReader(pr), end: make(chan struct{})}
	t.Cleanup(func() { _ = pr.Close(); _ = pw.Close() })
	go func() {
		f.code = run(pw, &f.errOut)
		close(f.end)
	}()
	if l := f.nextLine(t); l.Type != "reply" || l.Id != 1 || !l.Ok {
		t.Fatalf("subscribe was answered %+v", l)
	}
	return f
}

// The daemon's full decode decides the id of an error (examples/api.md, Envelope): a line
// that carries an id but has one wrong-typed field is `bad json`, answered with id 0. The verb
// must count that answer and end at once, not wait for an id that never comes.
func TestAPIWrongTypedFieldIsAnsweredWithIDZero(t *testing.T) {
	s := clienttest.Start(t, clienttest.Options{Operator: uint32(os.Getuid())})
	code, out, errOut := apiRun(t, "", "-api", s.Path(),
		`{"type":"status","id":1,"window":5}`, `{"type":"subscribe","id":1,"events":"x"}`,
		`{"type":"rule.add","id":2,"program":"curl","to":"9.9.9.9/32","verdict":"allow","port":"443"}`)
	got := wantAnswers(t, code, out, errOut, "error:0 error:0 error:0")
	for _, l := range got {
		if !strings.Contains(l.Error, "bad json") {
			t.Fatalf("answer = %+v, want bad json", l)
		}
	}
}

// A signal while a request has no answer yet is not a clean end (only the follow phase ends
// cleanly on a signal): the verb exits 1 and says what is missing.
func TestAPIInterruptedBeforeTheAnswersExitsOne(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, daemon := net.Pipe()
	defer daemon.Close()
	deps := apiTestDeps
	deps.dial = func(context.Context, string) (net.Conn, error) { return client, nil }
	deps.timeout = 5 * time.Second // long enough that only the signal ends the wait
	// The daemon's side: take the request, never answer it, play the signal.
	go func() {
		_, _ = api.NewLineReader(daemon).ReadLine()
		cancel()
	}()
	var out, errOut strings.Builder
	code := runAPIWith(ctx, deps, []string{`{"type":"status","id":1}`}, strings.NewReader(""), &out, &errOut)
	if code != exitFail || out.String() != "" || !strings.Contains(errOut.String(), "snitch api: interrupted: 1 request(s) unanswered") {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
}

// runAPI takes its context from the configured notifier, installed for SIGINT and SIGTERM,
// and releases it on the way out; a "signal" (that context ending) ends a follow with exit 0.
// The notifier is a stand-in: no real signal reaches the test process.
func TestAPIRunAPIWiresTheSignalNotifier(t *testing.T) {
	s := clienttest.Start(t, clienttest.Options{Operator: uint32(os.Getuid())})
	type wiring struct {
		cancel context.CancelFunc
		sigs   []os.Signal
	}
	installed := make(chan wiring, 1)
	orig, stopped := apiLive, false
	apiLive.peer = apiTestDeps.peer
	apiLive.notify = func(ctx context.Context, sigs ...os.Signal) (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancel(ctx)
		installed <- wiring{cancel, sigs}
		return ctx, func() { stopped = true }
	}
	t.Cleanup(func() { apiLive = orig })
	f := startFollowWith(t, func(out, errw io.Writer) int {
		return runAPI([]string{"-api", s.Path(), "-follow", `{"type":"subscribe","id":1}`}, strings.NewReader(""), out, errw)
	})
	var w wiring
	select {
	case w = <-installed:
	case <-time.After(3 * time.Second):
		t.Fatal("runAPI did not install the notifier")
	}
	w.cancel() // the "signal"
	if code := f.awaitEnd(t); code != 0 || f.errOut.String() != "" || !stopped {
		t.Fatalf("signalled follow: code %d err %q notifier released %v", code, f.errOut.String(), stopped)
	}
	if len(w.sigs) != 2 || w.sigs[0] != os.Interrupt || w.sigs[1] != syscall.SIGTERM {
		t.Fatalf("the notifier was installed for %v", w.sigs)
	}
}

// A live configuration without a notifier is a wiring bug, reported as a contract violation.
func TestAPIRunAPIRequiresANotifier(t *testing.T) {
	orig := apiLive.notify
	apiLive.notify = nil
	t.Cleanup(func() { apiLive.notify = orig })
	v := contracttest.Panics(t, contract.Precondition, func() {
		runAPI(nil, strings.NewReader(""), io.Discard, io.Discard)
	})
	if v.Msg != "api: the signal notifier is required" {
		t.Fatalf("want the notifier violation, got %q", v.Msg)
	}
}
