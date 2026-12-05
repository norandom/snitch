// merge_temporary_test.go: the third rule source (desktop-split Req 4.4; design "temporary
// store"): the order file < overlay < temporary, the reported source "temporary", the inputs
// untouched, and the two-source result unchanged when the temporary source is empty (a
// differential run over the fixtures of merge_test.go and merge_name_test.go).
package rules_test

import (
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/norandom/snitch/internal/contract"
	"github.com/norandom/snitch/internal/contract/contracttest"
	"github.com/norandom/snitch/internal/rules"
)

// temporary parses src as the temporary source; the name it is parsed under is replaced by
// rules.SourceTemporary in the merge.
func temporary(t *testing.T, src string) *rules.File {
	t.Helper()
	f, err := rules.ParseOverlay(strings.NewReader(src), "store")
	if err != nil {
		t.Fatalf("temporary: %v", err)
	}
	return f
}

func mergeTemporary(t *testing.T, base, over, temp *rules.File) *rules.File {
	t.Helper()
	m, err := rules.MergeTemporary(base, over, temp)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func rulesOf(m *rules.File) string {
	var got []string
	for _, r := range m.Rules {
		got = append(got, keyOf(r)+" "+strconv.Itoa(int(r.Verdict))+" "+r.Source+" #"+strconv.Itoa(int(r.ID)))
	}
	return strings.Join(got, "; ")
}

// The same key in all three sources: the temporary rule is the one left, after the others.
func TestMergeTemporaryWinsOverOverlayAndFile(t *testing.T) {
	base := parseNamed(t, "base.toml", baseCurl+ruleTable("curl", "1.1.1.1", "tcp", "443", "allow")+
		ruleTable("curl", "2.2.2.2", "tcp", "443", "allow"))
	over := overlay(t, ruleTable("curl", "1.1.1.1", "tcp", "443", "allow")+ruleTable("curl", "3.3.3.3", "tcp", "443", "deny"))
	temp := temporary(t, ruleTable("curl", "1.1.1.1", "tcp", "443", "deny"))
	want := "curl 2.2.2.2/32 tcp 1 base.toml #1; curl 3.3.3.3/32 tcp 2 overlay.toml #2; curl 1.1.1.1/32 tcp 2 temporary #3"
	if got := rulesOf(mergeTemporary(t, base, over, temp)); got != want {
		t.Fatalf("order file < overlay < temporary\n got %s\nwant %s", got, want)
	}
}

// Each layer shadows only the keys it holds: a temporary rule replaces the file's rule where
// no overlay rule exists, and an overlay rule still replaces the file's rule beside it.
func TestMergeTemporaryShadowsOnlyItsOwnKeys(t *testing.T) {
	base := parseNamed(t, "base.toml", baseCurl+ruleTable("curl", "1.1.1.1", "tcp", "443", "allow")+
		ruleTable("curl", "2.2.2.2", "tcp", "443", "allow")+ruleTable("curl", "4.4.4.4", "", "", "allow"))
	over := overlay(t, ruleTable("curl", "2.2.2.2", "tcp", "443", "deny"))
	temp := temporary(t, ruleTable("curl", "1.1.1.1", "tcp", "443", "deny")+ruleTable("curl", "1.1.1.1", "tcp", "80", "deny"))
	want := "curl 4.4.4.4/32 any 1 base.toml #1; curl 2.2.2.2/32 tcp 2 overlay.toml #2; " +
		"curl 1.1.1.1/32 tcp 2 temporary #3; curl 1.1.1.1/32 tcp 2 temporary #4"
	m := mergeTemporary(t, base, over, temp)
	if got := rulesOf(m); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if base.Rules[0].Source != "base.toml" || base.Rules[0].ID != 1 || temp.Rules[0].Source != "store" || temp.Rules[1].ID != 2 {
		t.Fatal("MergeTemporary must not touch its inputs")
	}
}

// The temporary source may declare a program (a rule by path); it is reported as temporary
// and an overlay rule may not name it, since the overlay is merged first.
func TestMergeTemporaryProgramsAndSources(t *testing.T) {
	base := parseNamed(t, "base.toml", baseCurl)
	temp := temporary(t, "[[program]]\nname = \"dig\"\npaths = [\"/usr/bin/dig\"]\n"+ruleTable("dig", "9.9.9.9", "udp", "53", "deny"))
	m := mergeTemporary(t, base, overlay(t, ""), temp)
	if len(m.Programs) != 2 || m.Programs[1].Source != rules.SourceTemporary || m.Rules[0].Source != rules.SourceTemporary {
		t.Fatalf("got %+v", m)
	}
	_, err := rules.MergeTemporary(base, overlay(t, ruleTable("dig", "1.1.1.1", "", "", "deny")), temp)
	var e *rules.Error
	if !errors.As(err, &e) || e.File != "overlay.toml" || !strings.Contains(e.Msg, `undeclared program "dig"`) {
		t.Fatalf("want the overlay's error, got %v", err)
	}
	_, err = rules.MergeTemporary(base, overlay(t, ""), temporary(t, ruleTable("ghost", "1.1.1.1", "", "", "deny")))
	if !errors.As(err, &e) || e.File != rules.SourceTemporary {
		t.Fatalf("a temporary rule's error names the temporary source, got %v", err)
	}
	if rules.SourceTemporary != "temporary" {
		t.Fatalf("SourceTemporary = %q", rules.SourceTemporary)
	}
}

// mergeFixtures are the (base, overlay) pairs of merge_test.go and merge_name_test.go, the
// failing ones included.
func mergeFixtures() [][2]string {
	slots, replace := baseCurl, ""
	for i := 1; i <= rules.NameSlots; i++ {
		slots += ruleTable("curl", "github.com", "tcp", strconv.Itoa(i), "allow")
		replace += ruleTable("any", "github.com", "tcp", strconv.Itoa(i), "allow")
	}
	r := ruleTable
	return [][2]string{
		{baseCurl + r("curl", "1.1.1.1", "tcp", "443", "allow"), r("curl", "1.1.1.1", "tcp", "443", "deny")},
		{baseCurl + r("curl", "1.1.1.1", "tcp", "443", "allow") + r("curl", "1.1.1.1", "udp", "443", "allow") +
			r("curl", "9.9.9.9", "tcp", "443", "allow"), r("curl", "1.1.1.1", "", "443", "deny")},
		{baseCurl + r("curl", "1.1.1.1", "", "443", "allow"), r("curl", "1.1.1.1", "tcp", "443", "deny")},
		{baseCurl + r("curl", "1.1.1.1", "tcp", "443", "allow"), r("curl", "1.1.1.1", "tcp", "80", "deny")},
		{baseCurl + r("curl", "1.1.1.1", "tcp", "443", "allow"), r("any", "1.1.1.1", "tcp", "443", "deny")},
		{baseCurl, "\n[[program]]\nname  = \"curl\"\npaths = [\"/opt/curl\"]\n"},
		{baseCurl + r("curl", "1.1.1.1", "tcp", "443", "allow"), "[[program]]\nname = \"git\"\npaths = [\"/usr/bin/git\"]\n" + r("git", "2.2.2.2", "tcp", "22", "allow")},
		{baseCurl + r("curl", "1.1.1.1", "tcp", "443", "allow") + r("curl", "3.3.3.3", "tcp", "443", "allow") +
			r("curl", "4.4.4.4", "tcp", "443", "allow"), "[[program]]\nname = \"git\"\npaths = []\n" + r("curl", "3.3.3.3", "tcp", "443", "deny") + r("git", "5.5.5.5", "", "", "allow")},
		{baseCurl, r("ghost", "1.1.1.1", "tcp", "443", "deny")},
		{baseCurl, "[[program]]\nname  = \"fetch\"\npaths = [\"/usr/bin/curl\"]\n"},
		{baseCurl + r("curl", "1.1.1.1", "tcp", "443", "allow"), ""},
		{baseCurl + r("curl", "github.com", "", "443", "allow") + r("curl", "api.github.com", "tcp", "443", "allow") +
			r("any", "github.com", "tcp", "443", "allow") + r("curl", "github.com", "udp", "53", "allow"), r("curl", "GitHub.COM.", "tcp", "443", "allow")},
		{slots, r("any", "github.com", "udp", "53", "allow")},
		{replace, r("any", "github.com", "tcp", "1", "allow")},
	}
}

// Without temporary rules the three-source merge is the two-source merge: the same File (and
// so the same map content) or the same error, for an empty and for a nil-sliced source.
func TestMergeTemporaryEmptyIsTheTwoSourceMerge(t *testing.T) {
	for i, fx := range mergeFixtures() {
		for _, empty := range []*rules.File{{}, temporary(t, "")} {
			want, wantErr := rules.Merge(parseNamed(t, "base.toml", fx[0]), overlay(t, fx[1]))
			got, gotErr := rules.MergeTemporary(parseNamed(t, "base.toml", fx[0]), overlay(t, fx[1]), empty)
			if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(gotErr, wantErr) {
				t.Fatalf("fixture %d: three sources gave\n%+v %v\ntwo gave\n%+v %v", i, got, gotErr, want, wantErr)
			}
		}
	}
}

func TestMergeTemporaryContracts(t *testing.T) {
	f := parseNamed(t, "base.toml", baseCurl)
	contracttest.Panics(t, contract.Precondition, func() { rules.MergeTemporary(f, &rules.File{}, nil) })
	contracttest.Panics(t, contract.Precondition, func() { rules.MergeTemporary(nil, f, &rules.File{}) })
}
