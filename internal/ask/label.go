// label.go: the one naming rule of a program on screen (desktop-split 5.2, 5.3): its configured
// name when it has one, else its executable's path, else the label unidentified with the
// process name in parentheses when there is one. The terminal UI's tree and graph (through
// internal/table) and the tray's notes name a program through it, and the question popup is to
// do the same, so no two of them disagree and the daemon's wire name "unknown" (a program
// outside the rules file, kept on the wire for older clients) is never shown. The rule reads
// the three wire fields every event and every table entry carry; a caller sanitises the result
// for its own output.
//
// Fail-safe implications: none on kernel egress. A pure function over strings: nothing is
// written, and the label never feeds a rule (RuleFor and the dedupe key keep their own form).
package ask

// Label returns the name a program is shown by: its configured name when it has one, else its
// executable's path, else unidentified with the process name comm in parentheses when there is
// one.
func Label(program, path, comm string) string {
	switch {
	case program != "" && program != Unknown:
		return program
	case path != "":
		return path
	case comm != "":
		return Unidentified + " (" + comm + ")"
	}
	return Unidentified
}
