// apiverb.go: the `api` verb (requirement 12.2), a pass-through to the daemon's API. It sends
// the request lines it is given as arguments, or reads from standard input, verbatim and in
// order; prints every line the daemon sends as it arrives; and stops once each request has
// its answer, or with -follow stays connected and keeps printing pushed lines until a signal.
//
// Fail-safe implications: runs as the ordinary user and decides nothing. It forwards request
// lines as the calling user and the daemon authorises each one as it does for any client, so
// this verb adds no allow path and changes no mode by itself. It talks only to the daemon's
// unix socket and refuses a socket whose peer is not root before writing anything (the check
// verbs.Ask makes; the two texts are pinned equal); api.Parse reads a line, it never builds one.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/contract"
	"github.com/norandom/snitch/internal/jobs"
	"github.com/norandom/snitch/internal/verbs"
)

const (
	apiUsage   = "usage: snitch api [-api PATH] [-follow] [LINE...]"
	apiTimeout = 5 * time.Second // the request phase, as `default`; following has no deadline
)

// apiDeps are the verb's seams; tests replace them. notify has signal.NotifyContext's shape
// and gives runAPI the context a signal ends; timeout bounds the request phase.
type apiDeps struct {
	dial    func(context.Context, string) (net.Conn, error)
	peer    verbs.Peer
	timeout time.Duration
	notify  func(context.Context, ...os.Signal) (context.Context, context.CancelFunc)
}

// apiLive is the verb as the command line runs it.
var apiLive = apiDeps{dial: dialUnix, peer: peerCreds, timeout: apiTimeout, notify: signal.NotifyContext}

// apiOptions is what the flags say; the request lines are kept apart from them.
type apiOptions struct {
	apiPath string
	follow  bool
}

// envelope is what counting an answer needs from a daemon line.
type envelope struct {
	Type string `json:"type"`
	Id   int    `json:"id"`
}

// runAPI is the `api` verb from the command line: its context is the notifier's, so SIGINT
// and SIGTERM end a follow cleanly.
func runAPI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	contract.Require(apiLive.notify != nil, "api: the signal notifier is required")
	ctx, stop := apiLive.notify(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runAPIWith(ctx, apiLive, args, stdin, stdout, stderr)
}

// runAPIWith reads the command line (the request lines from the arguments or, when there
// are none, from standard input: one per line, blank lines skipped), then runs the exchange
// under ctx. ctx ending is the signal: in the request phase it leaves requests unanswered and
// exits 1; in the follow phase it is the clean end the task names and exits 0.
func runAPIWith(ctx context.Context, d apiDeps, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	o, lines, err := parseAPIArgs(args)
	if err == nil && len(lines) == 0 {
		lines, err = readAPILines(stdin)
	}
	if err == nil && len(lines) == 0 {
		err = errors.New("snitch: api wants request lines as arguments or on standard input")
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		_, _ = fmt.Fprintln(stderr, apiUsage)
		return exitUsage
	}
	if err := passThrough(ctx, d, o, lines, stdout); err != nil {
		_, _ = fmt.Fprintf(stderr, "snitch api: %v\n", err)
		return exitFail
	}
	return 0
}

// parseAPIArgs takes the flags wherever they stand, as the other verbs do, and leaves the
// request lines verbatim: each is opaque data, no word of it is read as a flag.
func parseAPIArgs(args []string) (o apiOptions, lines []string, err error) {
	rest := make([]string, 0, len(args))
	for _, a := range args {
		if a == "-follow" || a == "--follow" {
			o.follow = true
			continue
		}
		rest = append(rest, a)
	}
	o.apiPath, lines, err = extractAPIFlag(rest)
	if err == nil {
		err = apiFlagCheck(lines)
	}
	return o, lines, err
}

// apiFlagCheck refuses what can never be a request line: an unknown flag (requests are JSON
// objects, so none starts with a dash) and a line that spans lines.
func apiFlagCheck(lines []string) error {
	for i, l := range lines {
		if strings.HasPrefix(l, "-") {
			return fmt.Errorf("snitch: unknown argument %q", l)
		}
		if strings.Contains(l, "\n") {
			return fmt.Errorf("snitch: request line %d contains a newline", i+1)
		}
	}
	return nil
}

// readAPILines reads standard input to its end. A line is taken whole whatever its length, up
// to the client's own limit: the daemon judges whether it is too long, as for an argument.
func readAPILines(r io.Reader) ([]string, error) {
	lr := api.NewReplyReader(r)
	var lines []string
	for {
		line, err := lr.ReadLine()
		if errors.Is(err, api.ErrLineTooLong) {
			return nil, fmt.Errorf("snitch: standard input has a line longer than %d bytes", api.ReplyLimit)
		}
		if err == io.EOF {
			return lines, nil
		}
		if err != nil {
			return nil, fmt.Errorf("snitch: standard input: %w", err)
		}
		if s := string(line); strings.TrimSpace(s) != "" {
			lines = append(lines, s)
		}
	}
}

// passThrough is the exchange itself: dial under the request deadline, refuse a socket that
// is not root's before writing, send the lines, print one answer per line, then follow or
// return. The seams are required, not optional: a missing peer check would skip the refusal.
func passThrough(ctx context.Context, d apiDeps, o apiOptions, lines []string, stdout io.Writer) error {
	contract.Require(d.timeout > 0 && d.dial != nil && d.peer != nil, "api: the dialer, the peer check and the request deadline are required")
	askCtx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	conn, err := d.dial(askCtx, o.apiPath)
	if err != nil {
		return fmt.Errorf("cannot reach the daemon: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if err := checkAPIPeer(conn, d.peer); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	dl, _ := askCtx.Deadline()
	_ = conn.SetDeadline(dl)
	for _, l := range lines { // each request line as it is, ended with the newline the protocol wants
		if _, err := io.WriteString(conn, l+"\n"); err != nil {
			return fmt.Errorf("sending request lines: %w", err)
		}
	}
	if err := printAnswers(ctx, conn, expectedAnswers(lines), stdout); err != nil {
		return err
	}
	if !o.follow {
		return nil
	}
	return followPushes(ctx, conn, stdout)
}

// checkAPIPeer is the check verbs.Ask makes before writing (unexported there, so repeated
// rather than widened): a socket whose peer is known and not root is refused outright (13.8).
// TestAPIPinAgreesWithVerbsOnTheRootPeer keeps the two texts equal.
func checkAPIPeer(conn net.Conn, peer verbs.Peer) error {
	if uid, ok := peer(conn); ok && uid != 0 {
		return fmt.Errorf("socket belongs to uid %d, not root", uid)
	}
	return nil
}

// expectedAnswers counts the answers to wait for, by id, each predicted the way the daemon
// hands that id out (requestID), so two requests sharing an id wait for two answers.
func expectedAnswers(lines []string) map[int]int {
	want := map[int]int{}
	for _, l := range lines {
		want[requestID(l)]++
	}
	return want
}

// requestID is the id the daemon answers a request line with, predicted with the daemon's
// own decoder so the two cannot disagree: a line over the daemon's limit is discarded unread
// (id 0), one api.Parse refuses gets that error's id (0 for bad json, the carried id for a
// missing field or an unknown type), a good one the id it carries. Read-only: the line
// itself travels as it was given; nothing is built or sent from the result.
func requestID(line string) int {
	if len(line) > api.LineLimit {
		return 0
	}
	req, perr := api.Parse([]byte(line))
	if perr != nil {
		return perr.Id
	}
	return req.Id
}

// printAnswers prints every line as it comes until each request has its answer; pushed lines
// that arrive meanwhile are printed and not counted. The read ends at the connection's
// deadline, which is the request phase's.
func printAnswers(ctx context.Context, conn net.Conn, want map[int]int, stdout io.Writer) error {
	lr := api.NewReplyReader(conn)
	for unanswered(want) > 0 {
		line, err := lr.ReadLine()
		if err != nil {
			return shortRead(ctx, err, want)
		}
		if _, werr := fmt.Fprintf(stdout, "%s\n", line); werr != nil {
			return fmt.Errorf("writing the daemon's lines: %w", werr)
		}
		answerArrived(want, line)
	}
	return nil
}

// answerArrived books a reply or error whose id is still expected; pushed lines (events and
// such, id 0) are printed but never counted.
func answerArrived(want map[int]int, line []byte) {
	var e envelope
	if json.Unmarshal(line, &e) != nil || (e.Type != "reply" && e.Type != "error") || want[e.Id] <= 0 {
		return
	}
	want[e.Id]--
}

// unanswered is how many requests still lack their answer.
func unanswered(want map[int]int) int {
	n := 0
	for _, c := range want {
		n += c
	}
	return n
}

// shortRead says why the answers stopped: a signal (interrupted), the deadline (the daemon
// does not answer), the daemon closing the connection, or a failed read. ctx is the signal
// context: a derived one learns of the cancellation a beat later.
func shortRead(ctx context.Context, err error, want map[int]int) error {
	n := unanswered(want)
	switch {
	case ctx.Err() != nil:
		return fmt.Errorf("interrupted: %d request(s) unanswered", n)
	case errors.Is(err, os.ErrDeadlineExceeded):
		return fmt.Errorf("daemon does not answer: %d request(s) unanswered", n)
	}
	return fmt.Errorf("%w: %d request(s) unanswered", daemonLineErr(err), n)
}

// daemonLineErr names a failed read of the daemon's lines.
func daemonLineErr(err error) error {
	switch {
	case errors.Is(err, api.ErrLineTooLong):
		return fmt.Errorf("daemon sent a line longer than %d bytes", api.ReplyLimit)
	case errors.Is(err, io.EOF), errors.Is(err, net.ErrClosed):
		return errors.New("daemon closed the connection")
	}
	return fmt.Errorf("reading the daemon's lines: %w", err)
}

// followPushes prints what the daemon sends from here on, with no deadline, until ctx is
// cancelled (a signal: a clean end, nil) or the daemon closes the connection (an error).
func followPushes(ctx context.Context, conn net.Conn, stdout io.Writer) error {
	_ = conn.SetDeadline(time.Time{})
	// The signal is judged on the parent's ctx: the run's own learns of it a beat later, and
	// the connection is closed by then already.
	return jobs.Run(ctx, func(context.Context) error {
		lr := api.NewReplyReader(conn)
		for {
			line, err := lr.ReadLine()
			if ctx.Err() != nil {
				return nil // the signal closed the connection: the clean end, not a failure
			}
			if err != nil {
				return daemonLineErr(err)
			}
			if _, werr := fmt.Fprintf(stdout, "%s\n", line); werr != nil {
				return fmt.Errorf("writing the daemon's lines: %w", werr)
			}
		}
	})
}
