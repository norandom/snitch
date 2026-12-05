// ttl.go: the time-to-live of a rule addition (desktop-split Req 4.4; design "temporary
// store", "API additions"). On the wire it is the request's "ttl", a duration string in whole
// seconds from TTLMin to TTLMax ("15m"); Parse refuses any other value, and a ttl on any type
// but rule.add, with one of a few fixed messages that never quote the value.
//
// A daemon older than TTLSince decodes a request with an unknown field by ignoring the field
// (encoding/json's default, which Parse uses and older daemons used): it would write the rule as a
// PERMANENT one. A client therefore sends a ttl only when AcceptsTTL(status.version) holds,
// and offers no temporary answer otherwise (docs/frontends.md).
//
// Fail-safe implications: none on the decision path. Nothing here writes a rule or reads the
// write-gate fact; the daemon keeps temporary rules apart and merges them after the overlay
// (rules.MergeTemporary).
package api

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

// The bounds of a time-to-live, inclusive; the configuration's temporary key (internal/conf)
// uses the same, pinned by a test since neither package may import the other.
const (
	TTLMin = time.Minute
	TTLMax = 24 * time.Hour
)

// TTLSince is the first daemon version that accepts a ttl: the release that ships increment 4
// of desktop-split, set when that release is cut.
const TTLSince = "1.4.0"

// The refusals of a ttl. None quotes the value, however long it is.
var (
	errTTLType    = errors.New(`ttl: must be a string such as "15m"`)
	errTTLSyntax  = errors.New("ttl: not a duration such as 15m or 1h30m")
	errTTLWhole   = errors.New("ttl: must be whole seconds")
	errTTLRange   = errors.New("ttl: must be between 1m and 24h")
	errTTLNotHere = errors.New("ttl: only rule.add takes a time-to-live")
)

// ParseTTL reads a ttl: a Go duration string of whole seconds from TTLMin to TTLMax inclusive.
// The error is one of the fixed refusals above.
func ParseTTL(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	switch {
	case err != nil:
		return 0, errTTLSyntax
	case d%time.Second != 0:
		return 0, errTTLWhole
	case d < TTLMin || d > TTLMax:
		return 0, errTTLRange
	}
	return d, nil
}

// requestTTL checks the ttl of a parsed line: raw is nil when the line has no ttl key, and a
// key that is present (null included) on a type other than rule.add is refused, so Parse does
// not drop a ttl a client sent: the request either carries it on or is refused.
func requestTTL(typ string, raw json.RawMessage) (string, error) {
	if raw == nil {
		return "", nil
	}
	if typ != "rule.add" {
		return "", errTTLNotHere
	}
	var s *string
	if err := json.Unmarshal(raw, &s); err != nil || s == nil {
		return "", errTTLType
	}
	if _, err := ParseTTL(*s); err != nil {
		return "", err
	}
	return *s, nil
}

// AcceptsTTL reports whether a daemon reporting version (Status.Version) accepts a ttl: its
// numeric core MAJOR.MINOR.PATCH, after an optional leading "v" and before an optional "-" or
// "+" suffix, is at least TTLSince. The suffix is ignored, as the project's scratch and
// candidate tags (v1.3.0-split) are builds of their core's line. "dev" (a plain go build of
// any revision) and anything else unreadable count as too old: a client then offers no
// temporary answer, the safe side, since an old daemon would make the rule permanent.
func AcceptsTTL(version string) bool {
	have, ok := versionCore(version)
	since, _ := versionCore(TTLSince)
	if !ok {
		return false
	}
	for i := range have {
		if have[i] != since[i] {
			return have[i] > since[i]
		}
	}
	return true
}

// versionCore reads the three numbers of a version as AcceptsTTL describes it.
func versionCore(v string) ([3]uint64, bool) {
	var core [3]uint64
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != len(core) {
		return core, false
	}
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil { // also "" and a sign, which ParseUint refuses
			return core, false
		}
		core[i] = n
	}
	return core, true
}
