package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/norandom/snitch/internal/ask"
	"github.com/norandom/snitch/internal/conf"
)

func parseWatch(args []string, stderr io.Writer) (*watcher, error) {
	w := &watcher{path: defaultAPI, log: stderr}
	if len(args) >= 2 && args[0] == "-api" && args[1] != "" {
		w.path, args = args[1], args[2:]
	}
	if len(args) > 0 && (args[0] != "-terminal" || len(args) == 1) {
		return nil, errors.New("usage: snitch watch [-api PATH] [-terminal COMMAND [ARG...]]")
	}
	cfg, err := loadTUIConfig(tuiFlags{})
	if err != nil {
		return nil, err
	}
	if err = cfg.Problem(conf.KeySnooze); err != nil {
		return nil, err
	}
	w.queue = ask.NewQueue(cfg.Snooze)
	if len(args) > 0 {
		w.terminal = args[1:]
	} else {
		w.terminal, w.terminalErr = cfg.Terminal, cfg.Problem(conf.KeyTerminal)
	}
	return w, nil
}

// The lock stays on the same inode across sessions. Closing the descriptor
// releases it even on a crash, and the terminal does not inherit it.
func watchLock() (*os.File, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(home, ".config", "snitch")
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "watch.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("watcher already running")
		}
		return nil, err
	}
	return f, nil
}

func runWatch(args []string, stderr io.Writer) int {
	w, err := parseWatch(args, stderr)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return exitUsage
	}
	lock, err := watchLock()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "snitch watch:", err)
		return exitFail
	}
	defer func() { _ = lock.Close() }()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err = w.run(ctx, peerCreds); err != nil && !errors.Is(err, context.Canceled) {
		_, _ = fmt.Fprintln(stderr, "snitch watch:", err)
		return exitFail
	}
	return 0
}
