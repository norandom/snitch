package status

import (
	"os"
	"strings"
	"testing"
)

// identityValue is the form the daemon writes for the identity key (identity-subvolume): the
// warning's lines separated by tabs.
const identityValue = "warning: curl: on btrfs at /, /home: another file can carry this program's identity (btrfs subvolumes share one device and each numbers its inodes anew)\t" +
	"warning: a local user who can write somewhere on these filesystems can make another binary pass as these programs and get their rules"

// The identity key is optional and placed after tunnels, before version: the lines before it
// keep their bytes, its tabs survive the round trip, and a record without it is the record
// every earlier test pins.
func TestRecordIdentityAfterTunnelsAndRoundTrips(t *testing.T) {
	r := full
	r.Tunnels, r.Identity = tunnelsValue, identityValue
	path := statusPath(t)
	if err := Write(path, r); err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(fullBody, "version=", "tunnels="+tunnelsValue+"\nidentity="+identityValue+"\nversion=", 1)
	if b, err := os.ReadFile(path); err != nil || string(b) != want {
		t.Fatalf("body\n%s\n%v\nwant\n%s", b, err, want)
	}
	if got, err := Read(path); err != nil || got != r {
		t.Fatalf("round trip %+v, %v; want %+v", got, err, r)
	}
	if body := format(full); strings.Contains(body, "identity=") || body != fullBody {
		t.Fatalf("a record without identity: %s", body)
	}
}
