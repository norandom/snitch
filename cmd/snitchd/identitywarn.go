// identitywarn.go: the operator's warning for resolved executables whose identity another file
// can carry (rules.Exposures; roadmap item identity-subvolume): the lines `snitchd check`
// prints, the daemon logs once per load and the status carries.
//
// Fail-safe implications: none on kernel egress. The lines are computed after the rules are
// resolved and encoded and are kept beside the entries, which no line changes; nothing that
// writes a map or decides a verdict reads them. A failure of the detection is a note line, a
// panic in it is recovered into one, so it cannot stop a load.
package main

import (
	"fmt"
	"strings"

	"github.com/norandom/snitch/internal/rules"
)

var (
	identityTable = rules.OpenMountinfo // the mount table the warning reads; tests swap it
	exposuresOf   = rules.Exposures     // the detection; tests swap it to run without it
)

// maxIdentityPrograms bounds the per-program lines; the rest is one count line.
const maxIdentityPrograms = 10

// identityWarning is the warning's lines for res, nil when no executable is exposed: one line
// per exposed program (at most maxIdentityPrograms, then a count line) and one line of advice;
// or one note when the mount table could not be read.
func identityWarning(res *rules.Resolved) (lines []string) {
	defer func() {
		if recover() != nil {
			lines = []string{"identity check skipped: the detection failed"}
		}
	}()
	list, note := exposuresOf(res, identityTable)
	if note != "" {
		return []string{text(note)}
	}
	return exposureLines(list)
}

func exposureLines(list []rules.Exposure) []string {
	if len(list) == 0 {
		return nil
	}
	var lines []string
	can := false
	for i, e := range list {
		can = can || e.Can
		if i < maxIdentityPrograms {
			lines = append(lines, text("warning: "+exposureLine(e)))
		}
	}
	if len(list) > maxIdentityPrograms {
		lines = append(lines, fmt.Sprintf("warning: %d more programs not shown", len(list)-maxIdentityPrograms))
	}
	return append(lines, identityAdvice(can))
}

// exposureLine: `<program>: on <fstype> at <mounts>: another file can|may carry this program's
// identity (<why>)`.
func exposureLine(e rules.Exposure) string {
	at := strings.Join(e.Mounts, ", ")
	if e.More > 0 {
		at += fmt.Sprintf(" and %d more", e.More)
	}
	verb := "may"
	if e.Can {
		verb = "can"
	}
	return fmt.Sprintf("%s: on %s at %s: another file %s carry this program's identity (%s)", e.Program, e.FSType, at, verb, e.Why)
}

func identityAdvice(can bool) string {
	verb := "may be able to"
	if can {
		verb = "can"
	}
	return "warning: on these filesystems a local user of this host " + verb + " make another binary pass as these programs and get their rules; " +
		"verdicts are unchanged and the daemon keeps running; keep user-writable space off these filesystems " +
		"(docs/daemon.md, \"Program identity\"; tracked as identity-subvolume)"
}
