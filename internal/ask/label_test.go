package ask

import "testing"

// desktop-split 5.2, 5.3: one constant for the label the clients show, beside the wire name it
// replaces on screen; the wire name itself is not renamed.
func TestUnidentifiedLabel(t *testing.T) {
	if Unidentified != "unidentified" || Unknown != "unknown" || Unidentified == Unknown {
		t.Fatalf("labels: %q %q", Unidentified, Unknown)
	}
}
