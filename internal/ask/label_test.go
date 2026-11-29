package ask

import "testing"

// desktop-split 5.2, 5.3: one constant for the label the clients show, beside the wire name it
// replaces on screen; the wire name itself is not renamed.
func TestUnidentifiedLabel(t *testing.T) {
	if Unidentified != "unidentified" || Unknown != "unknown" || Unidentified == Unknown {
		t.Fatalf("labels: %q %q", Unidentified, Unknown)
	}
}

// desktop-split 5.2, 5.3: the one naming rule, over the three wire fields every event and
// table entry carry: a configured name, else the executable's path, else unidentified with the
// process name when there is one. The daemon's wire name is never the label.
func TestLabelNamesByNamePathOrUnidentified(t *testing.T) {
	for _, tc := range []struct{ program, path, comm, want string }{
		{"curl", "/usr/bin/curl", "curl", "curl"},
		{"curl", "", "", "curl"},
		{Unknown, "/usr/bin/dig", "", "/usr/bin/dig"},
		{Unknown, "/usr/bin/dig", "dig", "/usr/bin/dig"}, // the path names; the process name adds nothing
		{"", "/usr/bin/dig", "", "/usr/bin/dig"},
		{Unknown, "", "", "unidentified"},
		{"", "", "", "unidentified"},
		{Unknown, "", "curl", "unidentified (curl)"},
		{"", "", "curl", "unidentified (curl)"},
	} {
		if got := Label(tc.program, tc.path, tc.comm); got != tc.want {
			t.Errorf("Label(%q, %q, %q) = %q, want %q", tc.program, tc.path, tc.comm, got, tc.want)
		}
	}
}
