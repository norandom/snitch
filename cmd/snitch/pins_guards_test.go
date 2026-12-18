package main

import (
	"strings"
	"testing"
)

// onSendGuardLine allows client.Send's contract.Require precondition to name refused request types.
func onSendGuardLine(f pinFile, i int) bool {
	if f.pkg != module+"/internal/client" || f.name != "client.go" {
		return false
	}
	return strings.Contains(f.lines[i], "contract.Require") ||
		(i > 0 && strings.Contains(f.lines[i-1], "contract.Require"))
}

// onConfTagLine allows internal/conf/conf.go's `toml:"trial"` tag when no other "trial" appears on that line.
func onConfTagLine(f pinFile, line string) bool {
	if f.pkg != module+"/internal/conf" || f.name != "conf.go" {
		return false
	}
	const tag = "`toml:\"trial\"`"
	return strings.Contains(line, tag) && !strings.Contains(strings.ReplaceAll(line, tag, ""), `"trial"`)
}

// onCoverProtoLine allows internal/table/cover.go's isTCPOrUDP helper; cover.go is pinned to never import "net".
func onCoverProtoLine(f pinFile, line string) bool {
	return f.pkg == module+"/internal/table" && f.name == "cover.go" &&
		strings.HasPrefix(strings.TrimSpace(line), "func isTCPOrUDP(")
}

func TestConstraintPinsGuardHelpers(t *testing.T) {
	confFile := pinFile{pkg: module + "/internal/conf", name: "conf.go"}
	if !onConfTagLine(confFile, "\tTrial *string `toml:\"trial\"`") ||
		onConfTagLine(confFile, "\tTrial *string `toml:\"trial\"` // \"trial\"") ||
		onConfTagLine(pinFile{pkg: module + "/internal/conf", name: "other.go"}, "\tTrial *string `toml:\"trial\"`") {
		t.Fatal("onConfTagLine guard failed")
	}
	coverFile := pinFile{pkg: module + "/internal/table", name: "cover.go"}
	if !onCoverProtoLine(coverFile, `func isTCPOrUDP(p string) bool { return p == "tcp" || p == "udp" }`) ||
		onCoverProtoLine(coverFile, `return p == "tcp"`) ||
		onCoverProtoLine(pinFile{pkg: module + "/internal/table", name: "tree.go"}, `func isTCPOrUDP(p string) bool {}`) {
		t.Fatal("onCoverProtoLine guard failed")
	}
}

func TestQuestionPinsRejectTrial(t *testing.T) {
	for _, f := range []pinFile{
		{pkg: module + "/internal/popup", name: "model.go"},
		{pkg: module + "/cmd/snitch", name: "watch.go"},
	} {
		f.lines = []string{`api.Request{Type:"trial"}`}
		if allowRequestMention(f, 0, "trial") {
			t.Fatalf("%s allows trial", f.name)
		}
	}
}
