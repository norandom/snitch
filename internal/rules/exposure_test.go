package rules_test

import (
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/norandom/snitch/internal/rules"
)

// Recorded mount tables (/proc/self/mountinfo rows) of the layouts the warning distinguishes.
const (
	tabExt4  = "25 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw,errors=remount-ro\n"
	tabXFS   = "26 1 253:0 / / rw,relatime shared:1 - xfs /dev/mapper/root rw,attr2,inode64\n"
	tabBtrfs = "30 1 0:35 /@ / rw,relatime shared:1 - btrfs /dev/nvme0n1p2 rw,ssd,subvolid=256,subvol=/@\n" +
		"31 30 0:35 /@home /home rw,relatime shared:2 - btrfs /dev/nvme0n1p2 rw,ssd,subvolid=257,subvol=/@home\n" +
		"32 30 0:22 / /proc rw,nosuid shared:3 - proc proc rw\n"
	tabBtrfsData = tabExt4 + "40 25 0:41 / /data rw,relatime shared:5 - btrfs /dev/sdb1 rw,subvolid=5,subvol=/\n"
	tabTmpfs     = tabExt4 + "50 25 0:60 / /mnt/a rw - tmpfs t1 rw\n51 25 0:61 / /mnt/b rw - tmpfs t2 rw\n"
	ovlOneFS     = tabExt4 + "60 25 0:70 / /merged rw - overlay o rw,lowerdir=/srv/l1:/srv/l2,upperdir=/srv/u,workdir=/srv/w\n"
	ovlXinoOff   = tabTmpfs + "61 25 0:71 / /merged rw - overlay o ro,lowerdir=/mnt/a:/mnt/b,redirect_dir=on,xino=off\n"
	ovlXinoNone  = tabTmpfs + "61 25 0:71 / /merged rw - overlay o ro,lowerdir=/mnt/a:/mnt/b,redirect_dir=on\n"
	ovlXinoOn    = tabTmpfs + "61 25 0:71 / /merged rw - overlay o ro,lowerdir=/mnt/a:/mnt/b,redirect_dir=on,xino=on\n"
	// A container's own view: its root is the overlay, the layers live in the host's namespace.
	tabContainer = "700 650 0:45 / / rw,relatime - overlay overlay rw,lowerdir=/var/lib/docker/overlay2/l/AB:/var/lib/docker/overlay2/l/CD,upperdir=/var/lib/docker/overlay2/x/diff,workdir=/var/lib/docker/overlay2/x/work\n" +
		"701 700 0:50 / /proc rw,nosuid - proc proc rw\n"
	tabMalformed = "garbage\n30 1 zero:35 /@ / rw - btrfs /dev/x rw\n31 1 0:35 /@home /home rw btrfs\n\n"
)

func table(s string) func() (io.ReadCloser, error) {
	return func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(s)), nil }
}

// resolvedOn is a Resolved whose executables sit on the given kernel devices, one program each.
func resolvedOn(devs map[string]uint32) *rules.Resolved {
	r := &rules.Resolved{Programs: map[rules.ExeKey]uint32{}, Names: map[uint32]string{}}
	id := uint32(0)
	for name, dev := range devs {
		id++
		r.Names[id] = name
		r.Programs[rules.ExeKey{Ino: 257, Dev: dev}] = id
	}
	return r
}

func dev(major, minor uint32) uint32 { return major<<20 | minor }

func TestExposuresNoneOnExt4AndXFS(t *testing.T) {
	for name, c := range map[string]struct {
		tab string
		dev uint32
	}{"ext4": {tabExt4, dev(8, 1)}, "xfs": {tabXFS, dev(253, 0)}, "ext4 beside btrfs": {tabBtrfsData, dev(8, 1)}} {
		got, note := rules.Exposures(resolvedOn(map[string]uint32{"curl": c.dev}), table(c.tab))
		if len(got) != 0 || note != "" {
			t.Errorf("%s: want nothing, got %+v note %q", name, got, note)
		}
	}
}

func TestExposuresBtrfsRootWithSubvolumes(t *testing.T) {
	got, note := rules.Exposures(resolvedOn(map[string]uint32{"firefox": dev(0, 35)}), table(tabBtrfs))
	if note != "" || len(got) != 1 {
		t.Fatalf("want one exposure, got %+v note %q", got, note)
	}
	e := got[0]
	if e.Program != "firefox" || e.FSType != "btrfs" || !e.Can || !reflect.DeepEqual(e.Mounts, []string{"/", "/home"}) || e.More != 0 {
		t.Fatalf("got %+v", e)
	}
}

func TestExposuresBtrfsOtherThanRoot(t *testing.T) {
	got, _ := rules.Exposures(resolvedOn(map[string]uint32{"tool": dev(0, 41), "curl": dev(8, 1)}), table(tabBtrfsData))
	if len(got) != 1 || got[0].Program != "tool" || !reflect.DeepEqual(got[0].Mounts, []string{"/data"}) || !got[0].Can {
		t.Fatalf("want only tool on /data, got %+v", got)
	}
}

func TestExposuresOverlay(t *testing.T) {
	cases := []struct {
		name     string
		tab      string
		exposed  bool
		can      bool
		whyMatch string
	}{
		{"layers on one filesystem", ovlOneFS, false, false, ""},
		{"across filesystems, xino=off", ovlXinoOff, true, true, "xino=off"},
		{"across filesystems, xino not shown", ovlXinoNone, true, false, "default"},
		{"across filesystems, xino=on", ovlXinoOn, true, false, "xino=on"},
	}
	for _, c := range cases {
		devOvl := dev(0, 70)
		if c.tab != ovlOneFS {
			devOvl = dev(0, 71)
		}
		got, note := rules.Exposures(resolvedOn(map[string]uint32{"app": devOvl}), table(c.tab))
		if note != "" || (len(got) == 1) != c.exposed {
			t.Errorf("%s: exposed=%v, got %+v note %q", c.name, c.exposed, got, note)
			continue
		}
		if c.exposed && (got[0].Can != c.can || got[0].FSType != "overlay" || !strings.Contains(got[0].Why, c.whyMatch)) {
			t.Errorf("%s: got %+v, want can=%v and why with %q", c.name, got[0], c.can, c.whyMatch)
		}
	}
}

func TestExposuresContainerViewSaysMay(t *testing.T) {
	got, note := rules.Exposures(resolvedOn(map[string]uint32{"app": dev(0, 45)}), table(tabContainer))
	if note != "" || len(got) != 1 || got[0].Can || got[0].FSType != "overlay" {
		t.Fatalf("a root overlay whose layers are not in the table: want one 'may', got %+v note %q", got, note)
	}
}

func TestExposuresMalformedTableIsQuiet(t *testing.T) {
	got, note := rules.Exposures(resolvedOn(map[string]uint32{"a": dev(0, 35)}), table(tabMalformed))
	if len(got) != 0 || note != "" {
		t.Fatalf("want neither warning nor note, got %+v note %q", got, note)
	}
}

func TestExposuresUnreadableTableIsANoteOnly(t *testing.T) {
	open := func() (io.ReadCloser, error) { return nil, errors.New("permission denied") }
	got, note := rules.Exposures(resolvedOn(map[string]uint32{"a": dev(0, 35)}), open)
	if len(got) != 0 || !strings.Contains(note, "permission denied") {
		t.Fatalf("want a note and nothing else, got %+v note %q", got, note)
	}
}

func TestExposuresOnePerProgramAndFilesystemSorted(t *testing.T) {
	r := resolvedOn(map[string]uint32{})
	for i := 0; i < 15; i++ {
		id := uint32(i + 1)
		r.Names[id] = fmt.Sprintf("p%02d", 14-i)
		r.Programs[rules.ExeKey{Ino: uint64(100 + i), Dev: dev(0, 35)}] = id
		r.Programs[rules.ExeKey{Ino: uint64(200 + i), Dev: dev(0, 35)}] = id // a second executable, same filesystem
	}
	got, _ := rules.Exposures(r, table(tabBtrfs))
	if len(got) != 15 || got[0].Program != "p00" || got[14].Program != "p14" {
		t.Fatalf("want 15 sorted exposures, got %d: %+v", len(got), got)
	}
}

func TestExposuresBoundsMountPoints(t *testing.T) {
	tab := tabBtrfs
	for i := 0; i < 6; i++ {
		tab += fmt.Sprintf("%d 30 0:35 /@s%d /s%d rw - btrfs /dev/nvme0n1p2 rw\n", 80+i, i, i)
	}
	tab += "90 30 0:35 /@sp /with\\040space rw - btrfs /dev/nvme0n1p2 rw\n"
	got, _ := rules.Exposures(resolvedOn(map[string]uint32{"x": dev(0, 35)}), table(tab))
	if len(got) != 1 || len(got[0].Mounts) != 3 || got[0].More != 6 {
		t.Fatalf("want 3 mount points shown and 6 more, got %+v", got)
	}
}

func TestExposuresNothingResolvedReadsNoTable(t *testing.T) {
	open := func() (io.ReadCloser, error) { t.Fatal("the table was opened"); return nil, nil }
	if got, note := rules.Exposures(resolvedOn(map[string]uint32{}), open); got != nil || note != "" {
		t.Fatalf("got %+v %q", got, note)
	}
}
