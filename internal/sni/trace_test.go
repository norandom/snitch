// trace_test.go: a question's trace line on the wire (desktop-split 6.4). The adapter escapes
// the markup words of a body because the services parse body markup; the rendering's separator
// and the mark of a cut chain are not markup, so the line reaches the service as rendered,
// while a markup word inside an ancestor's path is escaped like any other.
package sni

import "testing"

func TestEscapeBodyLeavesATraceAsRendered(t *testing.T) {
	body := "Program: /usr/bin/curl\nStarted by: npm › /usr/bin/bash › /usr/bin/konsole … cut\nProtocol: tcp"
	if got := escapeBody(body); got != body {
		t.Fatalf("escapeBody changed a trace line:\n got %q\nwant %q", got, body)
	}
	if got, want := escapeBody("Started by: /opt/a&b › /usr/bin/make"), "Started by: /opt/a&amp;b › /usr/bin/make"; got != want {
		t.Fatalf("a markup word in an ancestor's path:\n got %q\nwant %q", got, want)
	}
}
