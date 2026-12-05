// identitywarn.go: the operator's warning for resolved executables whose identity another file
// can carry (rules.Exposures; roadmap item identity-subvolume): the lines `snitchd check`
// prints and the daemon logs when they change.
//
// Fail-safe implications: none on kernel egress. The daemon runs the detection after a
// snapshot's maps are applied and it is published, outside the reloader's lock and within
// identityBudget; nothing that writes a map or decides a verdict reads its lines. A failure of
// the detection is a note line, a panic in it is recovered into one, so it cannot stop a load.
package main

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/norandom/snitch/internal/rules"
)

var (
	identityTable  = rules.OpenMountinfo   // the mount table the warning reads; tests swap it
	exposuresOf    = rules.ExposuresWithin // the detection; tests swap it to run without it
	identityBudget = time.Second           // the detection's time; beyond it, a note
)

// maxIdentityPrograms bounds the per-entry lines; the rest is one count line.
const maxIdentityPrograms = 10

// identityGone is logged when a warning logged before no longer applies.
const identityGone = "the identity warning no longer applies: no configured executable is on a filesystem found exposed"

// identityWarning is the warning's lines for res, nil when no executable is exposed: one line
// per program and exposed filesystem (at most maxIdentityPrograms, then a count line) and one
// line of advice; or one note when the detection could not finish.
func identityWarning(res *rules.Resolved) (lines []string) {
	defer func() {
		if v := recover(); v != nil {
			lines = []string{text(fmt.Sprintf("identity check skipped: the detection failed: %v", v))}
		}
	}()
	deadline := time.Now().Add(identityBudget)
	list, note := exposuresOf(res, identityTable, func() bool { return !time.Now().Before(deadline) })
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
		lines = append(lines, fmt.Sprintf("warning: %d more entries (a program on one filesystem each) not shown", len(list)-maxIdentityPrograms))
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
	return "warning: a local user who can write somewhere on these filesystems " + verb + " make another binary pass as these programs and get their rules " +
		"(worked out from the kernel source, not demonstrated end to end); verdicts are unchanged and the daemon keeps running; " +
		"keep user-writable space off these filesystems (docs/daemon.md, \"Program identity\"; tracked as identity-subvolume)"
}

// identityWatch holds the warning's current lines. One detection runs at a time; a result for
// a snapshot that is no longer current is dropped, so a slow detection cannot overwrite a newer one.
type identityWatch struct {
	mu     sync.Mutex
	lines  []string
	detect func(*rules.Resolved) []string // nil: identityWarning
}

// update runs the detection for res, published before the call, and logs the lines when they
// differ from the previous ones: a new or changed warning in full, a gone one as identityGone.
func (w *identityWatch) update(res *rules.Resolved, current func() *snapshot, log func(string)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	detect := w.detect
	if detect == nil {
		detect = identityWarning
	}
	lines := detect(res)
	if cur := current(); cur == nil || cur.res != res || slices.Equal(lines, w.lines) {
		return
	}
	if len(lines) == 0 {
		log(identityGone)
	}
	for _, line := range lines {
		log(line)
	}
	w.lines = lines
}

// current is a copy of the lines in force.
func (w *identityWatch) current() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.lines)
}
