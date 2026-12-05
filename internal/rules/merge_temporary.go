// merge_temporary.go: the third rule source, temporary rules (desktop-split Req 4.4; design
// "temporary store"). The rules file, the overlay and the temporary rules are merged in that
// order: each later source replaces the earlier sources' rules that share a key with one of
// its own, exactly as the overlay does over the file (Merge). Merge itself is unchanged and
// stays the two-source merge every existing caller uses.
//
// Fail-safe implications: the result becomes BPF map content. With no temporary records the
// result is Merge's own, so nothing changes for a daemon without temporary rules. A temporary
// deny can replace a permanent allow (the purpose: "block for 15 minutes"); a temporary allow
// replacing a permanent deny is a loosening write. Nothing here reads the write-gate fact
// (api.Status.WriteGate) or decides who may write: the merge applies what its caller hands it.
// Gating loosening writes belongs in front of the store, in the API's write authorisation
// (the write-gate follow-up; internal/api/auth.go and the daemon's rule.add handler), and the
// question is to offer allow keys only while the status carries that fact (task 4.4).
package rules

import "github.com/norandom/snitch/internal/contract"

// SourceTemporary is the Source of every program and rule the temporary source contributes to
// a merged File, so the rules listing and an event's rule fact report "temporary" where they
// report the rules file's or the overlay's path for the other sources.
const SourceTemporary = "temporary"

// MergeTemporary merges base, overlay and temporary in that order into a new File (no input is
// changed). base and overlay are merged by Merge; temporary's records are then laid over that
// result the way Merge lays an overlay over a file: a rule of the result is dropped whole when
// any of its expanded keys is one a temporary rule encodes to, temporary's programs and rules
// are appended with Source set to SourceTemporary, and validation runs against the union (a
// temporary rule may name a program the file, the overlay or temporary declares; ids are dense
// in merged order). An error from the base and overlay merge is returned as Merge returns it.
// A temporary source without programs and rules returns Merge(base, overlay) unchanged.
func MergeTemporary(base, overlay, temporary *File) (*File, error) {
	contract.Require(temporary != nil, "MergeTemporary needs the temporary source")
	merged, err := Merge(base, overlay)
	if err != nil || len(temporary.Programs) == 0 && len(temporary.Rules) == 0 {
		return merged, err
	}
	return Merge(merged, asTemporary(temporary))
}

// asTemporary copies f's programs and rules with their Source set to SourceTemporary.
func asTemporary(f *File) *File {
	out := &File{Name: SourceTemporary, Programs: make([]Program, len(f.Programs)), Rules: make([]Rule, len(f.Rules))}
	copy(out.Programs, f.Programs)
	copy(out.Rules, f.Rules)
	for i := range out.Programs {
		out.Programs[i].Source = SourceTemporary
	}
	for i := range out.Rules {
		out.Rules[i].Source = SourceTemporary
	}
	return out
}
