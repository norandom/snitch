// releasepins_test.go: what the publish job's script and the workflow must
// never contain (desktop-split 1.5, the review of release_test.go's pins;
// requirement 11.1). release_test.go pins the lines that must stand in the
// script; these pins refuse four changes that leave every one of them
// standing and void its meaning: an option switched off after
// `set -euo pipefail`, a second `assets+=` adding an asset the check never
// saw, a function definition holding the check loop without ever running it,
// and any permission grant beyond the workflow's `contents: read` and the
// publish job's `contents: write`. The workflow is read as text; where a
// command is counted its comments are left out (commands), so a comment
// neither satisfies nor trips a pin. A red test here stops a release from
// publishing an unchecked asset, or with a grant nobody meant to give; it
// never touches a connection.
package lsm

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Text refused in the workflow, wherever a command may start: an option
// switched off (`set +e`, `set +o pipefail`, `set +euo pipefail`, through
// `command` or inside a branch alike), a function definition (`name() {`,
// `name () {`, `"name"() {`, `function name {`) and an assignment to the
// assets, an append included. An empty assignment such as `assets=()` names
// no function: a function's name stands directly before its parentheses.
var (
	optionOff      = regexp.MustCompile(`\bset[ \t]*\+`)
	functionDef    = regexp.MustCompile(`\bfunction\b|[A-Za-z_][A-Za-z0-9_]*["']?[ \t]*\(\)`)
	assetsAssigned = regexp.MustCompile(`\bassets[ \t]*\+?=`)
	assetsAppended = regexp.MustCompile(`\bassets\+=`)
)

// workflowLines returns the workflow's lines that are neither comments nor
// blank, as they stand.
func workflowLines(t *testing.T) []string {
	t.Helper()
	return strings.Split(commands(repoText(t, releaseYamlRelPath)), "\n")
}

// publishLines returns the publish script's command lines, as they stand.
func publishLines(t *testing.T) []string {
	t.Helper()
	return strings.Split(commands(publishScript(t)), "\n")
}

// matching returns, trimmed, the lines of lines the pattern matches.
func matching(lines []string, pattern *regexp.Regexp) []string {
	var found []string
	for _, line := range lines {
		if pattern.MatchString(line) {
			found = append(found, strings.TrimSpace(line))
		}
	}
	return found
}

// TestPublishNeverSwitchesAnOptionOff: no command of the publish script
// switches a shell option off, so `set -euo pipefail` holds to the end: a
// failed command stops the job, an unset name is an error and a failed pipe
// fails.
func TestPublishNeverSwitchesAnOptionOff(t *testing.T) {
	if found := matching(publishLines(t), optionOff); len(found) != 0 {
		t.Fatalf("the publish script switches an option off: %q", found)
	}
}

// TestPublishDefinesNoFunction: the publish script defines no shell
// function, so the check loop release_test.go pins as a whole line runs
// where it stands, at the top level, and is not merely held by a definition
// that nothing calls.
func TestPublishDefinesNoFunction(t *testing.T) {
	if found := matching(publishLines(t), functionDef); len(found) != 0 {
		t.Fatalf("the publish script defines a function: %q", found)
	}
}

// TestWorkflowAppendsToAssetsOnce: `assets+=` appears once in the whole
// workflow, and there it is the derive loop's: a second append, in either
// gh branch or after the check, would hand gh an asset the check never saw.
// The array is otherwise assigned once only, the emptying before the loop,
// so no re-assignment slips an asset in that way either.
func TestWorkflowAppendsToAssetsOnce(t *testing.T) {
	if found := matching(workflowLines(t), assetsAppended); !slices.Equal(found, []string{deriveLoop}) {
		t.Fatalf("`assets+=` stands on %q, want the derive loop's line alone: %q", found, deriveLoop)
	}
	if found := matching(workflowLines(t), assetsAssigned); !slices.Equal(found, []string{assetsEmpty, deriveLoop}) {
		t.Fatalf("`assets` is assigned on %q, want the emptying and the derive loop alone: %q", found, []string{assetsEmpty, deriveLoop})
	}
}

// yamlValue returns a line without the YAML comment a space introduces.
func yamlValue(line string) string {
	code, _, _ := strings.Cut(line, " #")
	return strings.TrimSpace(code)
}

// permissions returns where a workflow's `permissions:` keys stand (their
// indexes in lines) and every grant under or beside them, in file order.
func permissions(lines []string) (keys []int, grants []string) {
	for i, line := range lines {
		if !strings.HasPrefix(strings.TrimSpace(line), "permissions:") {
			continue
		}
		keys = append(keys, i)
		if inline := strings.TrimPrefix(strings.TrimSpace(line), "permissions:"); inline != "" {
			grants = append(grants, strings.TrimSpace(inline))
		}
		for _, grant := range lines[i+1:] {
			if outside(grant, indented(line)) {
				break
			}
			if text := yamlValue(grant); text != "" {
				grants = append(grants, text)
			}
		}
	}
	return keys, grants
}

// TestWorkflowGrantsExactlyTwoPermissions: the workflow grants exactly two
// permissions, `contents: read` keyed before `jobs:` as the default every
// job inherits and `contents: write` keyed in the publish job; no other key
// or value anywhere, under a job or beside the key.
func TestWorkflowGrantsExactlyTwoPermissions(t *testing.T) {
	lines := workflowLines(t)
	keys, grants := permissions(lines)
	if want := []string{"contents: read", "contents: write"}; !slices.Equal(grants, want) {
		t.Fatalf("the workflow grants %q, want exactly %q", grants, want)
	}
	jobs, start := slices.Index(lines, "jobs:"), slices.Index(lines, publishJobKey)
	end := start + 1 + len(jobLines(lines, publishJobKey))
	if len(keys) != 2 || keys[0] >= jobs || keys[1] <= start || keys[1] >= end {
		t.Fatalf("the `permissions:` keys stand at %v of %d lines: want the workflow's own before `jobs:`, the other in the publish job", keys, len(lines))
	}
}
