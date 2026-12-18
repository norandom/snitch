package spawn

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestTerminal(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "stub")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$OUT\"\nexit 3\n"), 0700); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "args")
	t.Setenv("OUT", out)
	exit, err := Terminal(t.Context(), []string{script, "--app-id=ask", "-e"}, "snitch", "ask", "-key", "$HOME; echo hi")
	if err != nil {
		t.Fatal(err)
	}
	if code := <-exit; code != 3 {
		t.Fatal(code)
	}
	if b, err := os.ReadFile(out); err != nil || string(b) != "--app-id=ask\n-e\nsnitch\nask\n-key\n$HOME; echo hi\n" {
		t.Fatalf("%s %v", b, err)
	}
	for _, args := range [][]string{nil, {"/no/such/terminal"}} {
		if _, err := Terminal(context.Background(), args); err == nil {
			t.Fatalf("started %q", args)
		}
	}
}
