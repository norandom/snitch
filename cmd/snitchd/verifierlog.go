package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/cilium/ebpf"
)

// verifierLog returns err's message for a log line, with the kernel verifier's whole log in
// place of the summary cilium/ebpf's VerifierError.Error() gives (its last line or two and
// "(N line(s) omitted)"). The first root check of the owners iterator printed only that
// summary; the omitted lines are the ones that show which instruction loaded the register the
// verifier rejected. An error without a VerifierError in its chain is returned as it is.
// Status and API reasons keep the short message: only the log line carries the whole log.
func verifierLog(err error) string {
	var ve *ebpf.VerifierError
	if !errors.As(err, &ve) || len(ve.Log) == 0 {
		return err.Error()
	}
	full := fmt.Sprintf("%+v", ve)
	msg := err.Error()
	if short := ve.Error(); strings.Contains(msg, short) {
		return strings.Replace(msg, short, full, 1)
	}
	return msg + "\n" + full
}

// verboseError carries an error with the message verifierLog gave it, for an error that is
// printed by a caller (the main program's load failure ends the daemon and main prints it).
type verboseError struct {
	err error
	msg string
}

func (e verboseError) Error() string { return e.msg }
func (e verboseError) Unwrap() error { return e.err }

// withVerifierLog wraps err so that its message is verifierLog's; nil stays nil.
func withVerifierLog(err error) error {
	if err == nil {
		return nil
	}
	return verboseError{err: err, msg: verifierLog(err)}
}
