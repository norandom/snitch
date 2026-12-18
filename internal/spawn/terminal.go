// Package spawn starts the user's terminal with a literal argument vector.
// It never interprets a shell command or changes firewall state.
package spawn

import (
	"context"
	"errors"
	"os/exec"
)

// Terminal returns a buffered, single-result exit channel. A failed Start
// leaves the question with the caller. Cancellation terminates the child and
// the waiter can reap it even after the watch loop has stopped receiving.
func Terminal(ctx context.Context, cmdline []string, argv ...string) (<-chan int, error) {
	if len(cmdline) == 0 || cmdline[0] == "" {
		return nil, errors.New("no terminal configured")
	}
	cmd := exec.CommandContext(ctx, cmdline[0], append(cmdline[1:len(cmdline):len(cmdline)], argv...)...)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	exit := make(chan int, 1)
	go func() {
		_ = cmd.Wait()
		exit <- cmd.ProcessState.ExitCode()
	}()
	return exit, nil
}
