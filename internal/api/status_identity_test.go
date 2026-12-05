package api

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The identity list is optional and last: absent when there is nothing to say, so old clients
// and old daemons read each other as before.
func TestStatusIdentityIsOptionalAndLast(t *testing.T) {
	s := Status{Hook: &HookStatus{}}
	if b := string(Encode(s)); strings.Contains(b, `"identity"`) {
		t.Fatalf("an empty identity list is encoded: %s", b)
	}
	s.Identity = &IdentityStatus{Lines: []string{"warning: x"}}
	if b := string(Encode(s)); !strings.HasSuffix(b, `,"identity":{"lines":["warning: x"]}}`+"\n") {
		t.Fatalf("the list closes the status: %s", b)
	}
}

// TestDocumentIdentityExampleRoundTrips holds the status's identity example in
// examples/api.md to the wire: it decodes into Status and encodes back to the same bytes.
func TestDocumentIdentityExampleRoundTrips(t *testing.T) {
	doc, err := os.ReadFile(apiDocument)
	if err != nil {
		t.Fatal(err)
	}
	_, after, found := strings.Cut(string(doc), "```json\n\"identity\": ")
	if !found {
		t.Fatalf("%s has no identity example", apiDocument)
	}
	list, ok := firstObject(after)
	if !ok {
		t.Fatal("the identity example is not closed")
	}
	var s Status
	if err := json.Unmarshal([]byte(`{"identity": `+list+`}`), &s); err != nil || s.Identity == nil || len(s.Identity.Lines) == 0 {
		t.Fatalf("the example does not decode into Status.Identity: %v", err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(list)); err != nil {
		t.Fatal(err)
	}
	if got := string(Encode(s)); !strings.HasSuffix(got, `,"identity":`+compact.String()+"}\n") {
		t.Fatalf("example\n doc %s\n got %s", compact.String(), got)
	}
}
