// guide_test.go: the front-end guide (docs/frontends.md; desktop-split task 1.7,
// requirements 12.1 to 12.5) against what the code pins. 12.4 says the shipped front ends
// use only what the guide documents, so every request type the allowlist of pins_test.go
// grants a front-end package must be described there as a table row that names the request
// and says what it is for - a bare mention of the word is not a description - and a task
// that grants a new request cannot land without its line in the guide (12.5). The guide's
// sections (12.1, 12.3) are pinned by their headings, and its example (12.2) is the file the
// smoke runs, byte for byte: the guide cannot drift from what is executed, and the example
// sends no request type the guide does not describe. The example's local-network check is
// held to the policy's own ask.Local, address by address.
package main

import (
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/norandom/snitch/internal/ask"
)

const (
	guideRelPath   = "../../docs/frontends.md"
	exampleRelPath = "../../scripts/frontend-example.sh"
	// The two headings the tests read the guide by.
	requestsHeading = "## Requests a front end sends"
	exampleHeading  = "## The complete minimal example"
)

// frontendPkgs are the packages of the shipped desktop front ends, by name: the tray, the
// question policy it shares with the terminal question, and their client. Each must keep an
// allowlist entry in pins_test.go.
var frontendPkgs = []string{
	module + "/internal/client",
	module + "/internal/ask",
	module + "/internal/tray",
	module + "/internal/sni",
}

// tuiPkgs are the terminal UI's own packages: the mode verbs they name are keys the operator
// presses in the TUI, behind its confirmations, and no front-end requests.
var tuiPkgs = map[string]bool{
	module + "/internal/tui":   true,
	module + "/internal/verbs": true,
	module + "/internal/table": true,
}

// guideHeadings are the sections 12.1, 12.3 and 12.5 ask for, in the order the guide tells
// them.
var guideHeadings = []string{
	"## Connect",
	requestsHeading,
	"## Read the state",
	"## Subscribe",
	"## Which events are questions",
	"## Answer with a rule",
	"## Find the operator",
	"## What a front end must never do",
	"## The daemon has the last word",
	exampleHeading,
	"## Stability of the documented facts",
}

func guideText(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.FromSlash(guideRelPath))
	if err != nil {
		t.Fatalf("read docs/frontends.md: %v", err)
	}
	return string(b)
}

// heldPackages lists the packages held to the guide, sorted: the front-end packages by name,
// and every other package the allowlist grants a request that is not the terminal UI's own.
// cmd/snitch is among the latter on purpose (the tray verb lives there, and so will the
// question verbs), and a front-end package pinned later is held without a change here; a
// helper that sends nothing is vacuous.
func heldPackages() []string {
	held := slices.Clone(frontendPkgs)
	for pkg, reqs := range allowedRequests {
		if len(reqs) > 0 && !tuiPkgs[pkg] && !slices.Contains(held, pkg) {
			held = append(held, pkg)
		}
	}
	slices.Sort(held)
	return held
}

// guideTable returns the rows of the markdown table under heading: a first cell that is one
// word in backticks (the request type) and the rest of the row (its purpose). The header and
// the separator rows have no backticked first cell and are skipped.
func guideTable(t *testing.T, guide, heading string) map[string]string {
	t.Helper()
	_, after, ok := strings.Cut(guide, heading+"\n")
	if !ok {
		t.Fatalf("docs/frontends.md has no heading %q", heading)
	}
	section, _, _ := strings.Cut(after, "\n## ")
	rows := map[string]string{}
	for _, line := range strings.Split(section, "\n") {
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if len(cells) < 2 {
			continue
		}
		name := strings.TrimSpace(cells[0])
		if len(name) < 3 || !strings.HasPrefix(name, "`") || !strings.HasSuffix(name, "`") || strings.ContainsAny(name, " \t") {
			continue
		}
		rows[strings.Trim(name, "`")] = strings.TrimSpace(strings.Join(cells[1:], "|"))
	}
	return rows
}

// TestGuideDescribesEveryFrontEndRequest (12.4, 12.5): each request type the allowlist grants
// a package held to the guide has a row under the requests heading, and the row says what the
// request is for: at least three words, so a row that only repeats the name fails too.
func TestGuideDescribesEveryFrontEndRequest(t *testing.T) {
	rows := guideTable(t, guideText(t), requestsHeading)
	seen := 0
	for _, pkg := range heldPackages() {
		reqs, ok := allowedRequests[pkg]
		if !ok {
			t.Fatalf("package %s has no request allowlist entry in pins_test.go", pkg)
		}
		for _, typ := range slices.Sorted(maps.Keys(reqs)) {
			seen++
			purpose, ok := rows[typ]
			if !ok {
				t.Errorf("docs/frontends.md has no table row for request %q under %q: %s is granted it, the guide must describe it", typ, requestsHeading, pkg)
				continue
			}
			if len(strings.Fields(purpose)) < 3 {
				t.Errorf("the guide's row for %q says only %q: it must name the request and its purpose", typ, purpose)
			}
		}
	}
	if seen == 0 {
		t.Fatal("no package held to the guide is granted a request: the scan read nothing")
	}
}

// TestGuideHasItsSections (12.1, 12.3, 12.5): the sections the requirement names are there,
// in order.
func TestGuideHasItsSections(t *testing.T) {
	guide := guideText(t)
	last := -1
	for _, h := range guideHeadings {
		i := strings.Index(guide, h+"\n")
		if i < 0 {
			t.Errorf("docs/frontends.md has no section %q", h)
			continue
		}
		if i < last {
			t.Errorf("docs/frontends.md: section %q comes before the one before it in the guide's order", h)
		}
		last = i
	}
}

// exampleBlock returns the first sh fenced block of the guide after the example's heading.
func exampleBlock(t *testing.T, guide string) string {
	t.Helper()
	_, after, ok := strings.Cut(guide, exampleHeading+"\n")
	if !ok {
		t.Fatalf("docs/frontends.md has no heading %q", exampleHeading)
	}
	_, block, ok := strings.Cut(after, "```sh\n")
	if !ok {
		t.Fatalf("docs/frontends.md has no sh code block under %q", exampleHeading)
	}
	code, _, ok := strings.Cut(block, "\n```\n")
	if !ok {
		t.Fatalf("the example's code block under %q never closes", exampleHeading)
	}
	return code
}

// exampleScript returns scripts/frontend-example.sh as it is.
func exampleScript(t *testing.T) string {
	t.Helper()
	script, err := os.ReadFile(filepath.FromSlash(exampleRelPath))
	if err != nil {
		t.Fatalf("read scripts/frontend-example.sh: %v", err)
	}
	return string(script)
}

// TestGuideCarriesTheExampleVerbatim (12.2): the example in the guide is the file the smoke
// runs, byte for byte; the file is executable; and it sends no request type the guide does
// not describe - the status, the subscription and the one rule addition at least.
func TestGuideCarriesTheExampleVerbatim(t *testing.T) {
	guide := guideText(t)
	script := exampleScript(t)
	if block := exampleBlock(t, guide); block != strings.TrimSuffix(script, "\n") {
		t.Fatalf("the example under %q differs from scripts/frontend-example.sh: the guide carries the file as it is", exampleHeading)
	}
	info, err := os.Stat(filepath.FromSlash(exampleRelPath))
	if err != nil || info.Mode()&0o111 == 0 {
		t.Fatalf("scripts/frontend-example.sh is not executable (mode %v)", info.Mode())
	}
	rows := guideTable(t, guide, requestsHeading)
	sent := map[string]bool{}
	for _, typ := range daemonRequests {
		if strings.Contains(script, `"type":"`+typ+`"`) {
			sent[typ] = true
			if _, ok := rows[typ]; !ok {
				t.Errorf("the example sends request %q, which the guide does not describe", typ)
			}
		}
	}
	for _, typ := range []string{"status", "subscribe", "rule.add"} {
		if !sent[typ] {
			t.Errorf("the example no longer sends %q", typ)
		}
	}
}

// The addresses of internal/ask's TestLocal, the policy's own: on fail-safe 2's local
// network (IPv4, IPv6, the IPv4-mapped forms and a zoned address), and outside of it.
var (
	policyLocalAddresses = []string{
		"10.0.0.0", "10.255.255.255", "172.16.0.0", "172.31.255.255", "192.168.0.0", "192.168.255.255",
		"169.254.0.0", "169.254.255.255", "127.0.0.0", "127.255.255.255", "fc00::", "fdff::1",
		"fe80::", "fe80::1%eth0", "febf::1", "::1", "::1%lo", "::ffff:10.0.0.1", "::ffff:172.16.0.1",
		"::ffff:192.168.1.1", "::ffff:169.254.1.1", "::ffff:127.0.0.1",
	}
	policyRemoteAddresses = []string{
		"9.255.255.255", "11.0.0.0", "172.15.255.255", "172.32.0.0", "192.167.255.255", "192.169.0.0",
		"169.253.255.255", "169.255.0.0", "126.255.255.255", "128.0.0.0", "fbff::1", "fe00::", "fe7f::1",
		"fec0::", "::", "::2", "2001:db8::1", "::ffff:8.8.8.8", "::ffff:172.32.0.1",
	}
)

// exampleFunction returns one function of the example, from its `name() {` line to the
// closing brace at column 0.
func exampleFunction(script, name string) (string, bool) {
	lines := strings.Split(script, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, name+"() {") {
			continue
		}
		for j := i; j < len(lines); j++ {
			if lines[j] == "}" {
				return strings.Join(lines[i:j+1], "\n"), true
			}
		}
	}
	return "", false
}

// exampleSaysLocal runs the example's is_local under sh on the addresses and answers, per
// address, whether it said local.
func exampleSaysLocal(t *testing.T, fn string, addrs []string) []bool {
	t.Helper()
	harness := fn + "\nfor a in \"$@\"; do if is_local \"$a\"; then echo local; else echo remote; fi; done\n"
	out, err := exec.Command("sh", append([]string{"-c", harness, "is-local"}, addrs...)...).Output()
	if err != nil {
		t.Fatalf("the example's is_local under sh: %v", err)
	}
	words := strings.Fields(string(out))
	if len(words) != len(addrs) {
		t.Fatalf("the example's is_local answered %d times for %d addresses", len(words), len(addrs))
	}
	said := make([]bool, len(addrs))
	for i, w := range words {
		said[i] = w == "local"
	}
	return said
}

// TestGuideExampleJudgesTheLocalNetworkLikeThePolicy (12.1, 12.2): the example's own
// local-network check, read as text, answers like the policy's ask.Local for every address
// the policy's test names - IPv4, IPv6, the IPv4-mapped forms and a zoned address. This is
// where "applies the policy above" can fail silently: a text match that never fires still
// runs (the review of round 1 found every mapped form answered "not local").
func TestGuideExampleJudgesTheLocalNetworkLikeThePolicy(t *testing.T) {
	fn, ok := exampleFunction(exampleScript(t), "is_local")
	if !ok {
		t.Fatal("scripts/frontend-example.sh has no function is_local")
	}
	addrs := append(slices.Clone(policyLocalAddresses), policyRemoteAddresses...)
	said := exampleSaysLocal(t, fn, addrs)
	for i, s := range addrs {
		if want := ask.Local(netip.MustParseAddr(s)); said[i] != want {
			t.Errorf("the example's is_local says local=%v for %s; the policy's ask.Local says %v", said[i], s, want)
		}
	}
}
