package rules_test

import (
	"strings"
	"testing"

	"github.com/norandom/snitch/internal/rules"
)

// Overlay rows as the kernel prints them (the first two recorded on Linux 7.3), each over a
// table where the root is ext4 8:1, /u and "/sp ace" are tmpfs 0:61 and 0:62, /b is btrfs 0:35
// and /in is an overlay 0:80 with xino=off over two tmpfs.
const layersBase = tabExt4 +
	"50 25 0:61 / /u rw - tmpfs t1 rw\n" +
	"51 25 0:62 / /sp\\040ace rw - tmpfs t2 rw\n" +
	"52 25 0:35 / /b rw - btrfs /dev/sdb1 rw,subvolid=5,subvol=/\n" +
	"53 25 0:63 / /t1 rw - tmpfs t3 rw\n54 25 0:64 / /t2 rw - tmpfs t4 rw\n" +
	"55 25 0:80 / /in rw - overlay o ro,lowerdir=/t1:/t2,xino=off\n"

func TestExposuresOverlayLayerForms(t *testing.T) {
	cases := []struct {
		name, opts string
		exposed    bool
		can        bool
		why        string
	}{
		{"upperdir on another filesystem (a live system)", "rw,lowerdir=/srv/a,upperdir=/u/up,workdir=/u/wk,redirect_dir=nofollow,uuid=null,xino=off", true, true, "xino=off"},
		{"lowerdir+ with an escaped path", "ro,lowerdir+=/srv/a,lowerdir+=/sp\\040ace,redirect_dir=on,xino=off", true, true, "xino=off"},
		{"lowerdir with an escaped path", "ro,lowerdir=/srv/a:/sp\\040ace,xino=off", true, true, "xino=off"},
		{"datadir+", "ro,lowerdir+=/srv/a,datadir+=/sp\\040ace/data,xino=off", true, true, "xino=off"},
		{"one layer on btrfs", "ro,lowerdir=/b/l1:/b/l2,xino=off", true, false, "btrfs"},
		{"a layer on an overlay (nested)", "ro,lowerdir=/in/s1:/in/s2,xino=off", true, false, "another overlay"},
		{"relative layer paths", "rw,lowerdir=1160/fs:120/fs,upperdir=/srv/up", true, false, "not in this mount table"},
		{"lowerdir+ on one filesystem", "ro,lowerdir+=/srv/a,lowerdir+=/srv/b,xino=off", false, false, ""},
	}
	for _, c := range cases {
		tab := layersBase + "60 25 0:90 / /merged rw - overlay o " + c.opts + "\n"
		got, note := rules.Exposures(resolvedOn(map[string]uint32{"app": dev(0, 90)}), table(tab))
		if note != "" || (len(got) == 1) != c.exposed {
			t.Errorf("%s: exposed=%v, got %+v note %q", c.name, c.exposed, got, note)
			continue
		}
		if c.exposed && (got[0].Can != c.can || !strings.Contains(got[0].Why, c.why)) {
			t.Errorf("%s: got %+v, want can=%v and why with %q", c.name, got[0], c.can, c.why)
		}
	}
}

// TestExposuresStackedMountTopWins: of two mounts on one mount point the later row, the one
// on top, holds the layer.
func TestExposuresStackedMountTopWins(t *testing.T) {
	tab := layersBase + "56 25 0:61 / /st rw - tmpfs under rw\n57 25 0:65 / /st rw - tmpfs top rw\n" +
		"60 25 0:90 / /merged rw - overlay o ro,lowerdir=/st/l:/u/l,xino=off\n"
	got, _ := rules.Exposures(resolvedOn(map[string]uint32{"app": dev(0, 90)}), table(tab))
	if len(got) != 1 || !got[0].Can {
		t.Fatalf("/st is 0:65 on top of 0:61, /u is 0:61: want two filesystems, can; got %+v", got)
	}
}

func TestExposuresWithinStopsAtTheBudget(t *testing.T) {
	calls := 0
	expired := func() bool { calls++; return calls > 1 }
	got, note := rules.ExposuresWithin(resolvedOn(map[string]uint32{"a": dev(0, 35)}), table(strings.Repeat(tabBtrfs, 3000)), expired)
	if len(got) != 0 || !strings.Contains(note, "time budget") {
		t.Fatalf("want a note and no list, got %+v note %q", got, note)
	}
}

func TestExposuresOverlongRowIsANote(t *testing.T) {
	long := "60 25 0:90 / /merged rw - overlay o ro,lowerdir=/" + strings.Repeat("x", 1<<20) + "\n"
	got, note := rules.Exposures(resolvedOn(map[string]uint32{"a": dev(0, 35)}), table(tabBtrfs+long))
	if len(got) != 0 || !strings.Contains(note, "mount table not read") {
		t.Fatalf("want a note, got %+v note %q", got, note)
	}
}

func TestExposuresWithinAsksTheBudgetWhileClassifying(t *testing.T) {
	expired := func() bool { return true } // a short table is read without asking
	got, note := rules.ExposuresWithin(resolvedOn(map[string]uint32{"a": dev(0, 35)}), table(tabBtrfs), expired)
	if len(got) != 0 || !strings.Contains(note, "time budget") {
		t.Fatalf("want a note and no list, got %+v note %q", got, note)
	}
}
