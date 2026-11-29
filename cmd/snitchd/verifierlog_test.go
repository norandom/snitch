package main

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"
)

// rejection is a verifier rejection shaped like the owners iterator's first load: a log of
// several lines of which Error() shows only the last.
func rejection() error {
	ve := &ebpf.VerifierError{Cause: syscall.EACCES, Log: []string{
		"0: R1=ctx() R10=fp0",
		"0: (79) r2 = *(u64 *)(r1 +8)         ; R2_w=ptr_or_null_task_struct(id=1)",
		"5: (79) r6 = *(u64 *)(r1 +24)        ; R6_w=ptr_or_null_file(id=3)",
		"10: (0f) r3 += r1",
		"R3 pointer arithmetic on ptr_or_null_ prohibited, null-check it first",
		"processed 11 insns (limit 1000000)",
	}}
	return fmt.Errorf("assign values: field OwnerOfFile: program owner_of_file: load program: %w", ve)
}

func TestVerifierLogPrintsTheWholeLog(t *testing.T) {
	err := rejection()
	if !strings.Contains(err.Error(), "line(s) omitted") {
		t.Fatalf("precondition: the summary omits lines: %q", err.Error())
	}
	got := verifierLog(err)
	for _, want := range []string{
		"assign values: field OwnerOfFile: program owner_of_file: load program: ",
		"5: (79) r6 = *(u64 *)(r1 +24)",
		"10: (0f) r3 += r1",
		"R3 pointer arithmetic on ptr_or_null_ prohibited",
		"processed 11 insns",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("log line lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "omitted") {
		t.Errorf("log line still omits lines:\n%s", got)
	}
}

func TestVerifierLogLeavesOtherErrorsAlone(t *testing.T) {
	for _, err := range []error{
		errors.New("attach: no such file"),
		fmt.Errorf("load: %w", &ebpf.VerifierError{Cause: syscall.EPERM}), // no log at all
	} {
		if got := verifierLog(err); got != err.Error() {
			t.Errorf("verifierLog(%q) = %q", err, got)
		}
	}
}

func TestWithVerifierLogKeepsTheChain(t *testing.T) {
	if withVerifierLog(nil) != nil {
		t.Fatal("nil became an error")
	}
	err := withVerifierLog(rejection())
	var ve *ebpf.VerifierError
	if !errors.As(err, &ve) || !errors.Is(err, syscall.EACCES) {
		t.Fatalf("the chain is lost: %v", err)
	}
	if !strings.Contains(fmt.Errorf("load: %w", err).Error(), "5: (79) r6 = *(u64 *)(r1 +24)") {
		t.Errorf("the wrapped message lacks the whole log: %v", err)
	}
}

// A verifier rejection of the owners iterator: the one log line carries the whole log, while
// the section's reason, which the status and the API serve, keeps the short message.
func TestOwnerLookupLogsTheWholeVerifierLog(t *testing.T) {
	r := newOwnersRig(t)
	r.loadErr = rejection()
	r.build()
	if len(r.logs) != 1 || !strings.Contains(r.logs[0], "5: (79) r6 = *(u64 *)(r1 +24)") ||
		!strings.HasPrefix(r.logs[0], "owners iterator unavailable: assign values: ") {
		t.Fatalf("one line with the whole log, got %q", r.logs)
	}
	if c := r.o.counters(); c.Reason != r.loadErr.Error() {
		t.Fatalf("the reason must stay the short message: %q", c.Reason)
	}
}
