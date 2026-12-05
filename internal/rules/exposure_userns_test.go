package rules_test

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/norandom/snitch/internal/rules"
)

// overlayScript mounts, in a private mount namespace, two tmpfs layers with one file each
// and two overlays of them, xino=off and xino at the kernel's default; it prints the inode
// numbers of the two files under the xino=off overlay, a separator and the mount table.
const overlayScript = `set -e
d=$(mktemp -d)
mkdir $d/a $d/b $d/off $d/def
mount -t tmpfs t1 $d/a; mount -t tmpfs t2 $d/b
echo x > $d/a/f1; echo y > $d/b/f2
mount -t overlay o1 -o lowerdir=$d/a:$d/b,xino=off $d/off
mount -t overlay o2 -o lowerdir=$d/a:$d/b $d/def
stat -c %i $d/off/f1 $d/off/f2
echo ---
cat /proc/self/mountinfo`

// TestExposuresRealOverlayInUserNamespace builds the overlay case on this kernel, unprivileged:
// under xino=off two files share an inode number on the overlay's one device, and the warning
// says "can"; at the kernel's default it says "may". Skipped where user namespaces or the
// mounts are refused.
func TestExposuresRealOverlayInUserNamespace(t *testing.T) {
	out, err := exec.Command("unshare", "-rm", "sh", "-c", overlayScript).Output()
	if err != nil {
		t.Skipf("no unprivileged mount namespace with overlayfs here: %v", err)
	}
	inos, tab, _ := strings.Cut(string(out), "---\n")
	if f := strings.Fields(inos); len(f) != 2 || f[0] != f[1] {
		t.Fatalf("under xino=off the two files should share an inode number, got %q", inos)
	}
	for mount, wantCan := range map[string]bool{"/off": true, "/def": false} {
		dev, ok := overlayDev(tab, mount)
		if !ok {
			t.Fatalf("no overlay row for %s in\n%s", mount, tab)
		}
		got, note := rules.Exposures(resolvedOn(map[string]uint32{"app": dev}), table(tab))
		if note != "" || len(got) != 1 || got[0].Can != wantCan || got[0].FSType != "overlay" {
			t.Errorf("%s: want one exposure with can=%v, got %+v note %q", mount, wantCan, got, note)
		}
	}
}

// overlayDev is the kernel device of the overlay mounted at a path ending in suffix.
func overlayDev(tab, suffix string) (uint32, bool) {
	for _, line := range strings.Split(tab, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || !strings.HasSuffix(f[4], suffix) || !strings.Contains(line, " - overlay ") {
			continue
		}
		maj, min, _ := strings.Cut(f[2], ":")
		a, errA := strconv.ParseUint(maj, 10, 32)
		b, errB := strconv.ParseUint(min, 10, 32)
		return dev(uint32(a), uint32(b)), errA == nil && errB == nil
	}
	return 0, false
}
