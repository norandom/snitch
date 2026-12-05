package rules

// exposure.go: which resolved executables lie on a filesystem where another file can carry
// the identity the kernel program matches (the superblock device and the inode number; roadmap
// item identity-subvolume). On btrfs every subvolume shares the superblock's device and numbers
// its inodes anew, and an unprivileged user can create a subvolume; on an overlayfs whose layers
// are on several filesystems and whose inode numbers are not made unique (xino off), files of
// two layers keep their own inode numbers under the overlay's one device (kernel
// Documentation/filesystems/overlayfs.rst, "Inode properties" and "xino"). The result is text
// for the operator: `snitchd check` and the daemon's log.
//
// Fail-safe implications: none on kernel egress. Nothing here changes a Resolved, an identity,
// an entry or a map, and no verdict reads the result. The mount table is read once per call;
// a table that cannot be read gives no exposures and a note, never an error for the rules.

import (
	"errors"
	"io"
	"sort"
	"strings"
)

// Exposure is one program with an executable on a filesystem where two files can share an
// identity (Can), or where the mount table cannot tell whether they can (not Can: "may").
type Exposure struct {
	Program string   // the program's name in the rules file
	FSType  string   // the filesystem type as the mount table names it: "btrfs" or "overlay"
	Mounts  []string // where that filesystem is mounted in the daemon's namespace, at most maxExposureMounts
	More    int      // further mount points of the filesystem, not in Mounts
	Can     bool     // true: two files can share the identity; false: they may, the table cannot tell
	Why     string   // the evidence, one short phrase
}

// maxExposureMounts bounds the mount points one Exposure lists.
const maxExposureMounts = 3

// noteBudget is the note of a detection stopped by its time budget.
const noteBudget = "identity check stopped: over its time budget"

// Exposures reads the mount table once through open and returns, sorted by program name, one
// Exposure per program and exposed filesystem holding one of its resolved executables. A
// device the table has no row for (the stat fallback of FS.Identity) is not reported. With
// nothing resolved the table is not read. note is set, and the list empty, when the table
// could not be read (a row longer than maxMountinfoLine included).
func Exposures(res *Resolved, open func() (io.ReadCloser, error)) (list []Exposure, note string) {
	return ExposuresWithin(res, open, nil)
}

// ExposuresWithin is Exposures that asks expired (nil: never) while it reads and classifies,
// and stops with a note and no list once it answers true.
func ExposuresWithin(res *Resolved, open func() (io.ReadCloser, error), expired func() bool) (list []Exposure, note string) {
	if res == nil || len(res.Programs) == 0 {
		return nil, ""
	}
	if expired == nil {
		expired = func() bool { return false }
	}
	tab, err := readMounts(open, expired)
	if errors.Is(err, errBudget) {
		return nil, noteBudget
	}
	if err != nil {
		return nil, "identity check skipped: mount table not read: " + err.Error()
	}
	type progDev struct{ id, dev uint32 }
	seen := map[progDev]bool{}
	byDev := map[uint32]*Exposure{}
	for key, id := range res.Programs {
		if expired() {
			return nil, noteBudget
		}
		if pd := (progDev{id, key.Dev}); !seen[pd] {
			seen[pd] = true
			if e := tab.exposureCached(key.Dev, byDev); e != nil {
				out := *e
				out.Program = res.Names[id]
				list = append(list, out)
			}
		}
	}
	sort.Slice(list, func(i, j int) bool { return exposureLess(&list[i], &list[j]) })
	return list, ""
}

func exposureLess(a, b *Exposure) bool {
	if a.Program != b.Program {
		return a.Program < b.Program
	}
	return exposureOrder(a) < exposureOrder(b)
}

// exposureOrder is what orders one program's entries: every fact its line is made of, so two
// entries that tie here print the same line and their order does not show.
func exposureOrder(e *Exposure) string {
	return e.FSType + "\x00" + strings.Join(e.Mounts, "\x00") + "\x00" + e.Why
}

// exposureCached classifies dev once per call; nil is a filesystem without the weakness.
func (t *mountTable) exposureCached(dev uint32, cache map[uint32]*Exposure) *Exposure {
	if e, ok := cache[dev]; ok {
		return e
	}
	e := t.exposure(dev)
	cache[dev] = e
	return e
}

// exposure is dev's filesystem classified from its first row: btrfs is exposed, an overlay as
// overlayShare decides, any other type is not.
func (t *mountTable) exposure(dev uint32) *Exposure {
	rows := t.byDev[dev]
	if len(rows) == 0 {
		return nil
	}
	e := &Exposure{FSType: rows[0].fstype}
	switch e.FSType {
	case "btrfs":
		e.Can, e.Why = true, "btrfs subvolumes share one device and each numbers its inodes anew"
	case "overlay":
		exposed, can, why := t.overlayShare(rows[0])
		if !exposed {
			return nil
		}
		e.Can, e.Why = can, why
	default:
		return nil
	}
	e.Mounts, e.More = mountPoints(rows)
	return e
}

// mountPoints is the distinct mount points of rows in table order, cut to maxExposureMounts.
func mountPoints(rows []mountRow) (shown []string, more int) {
	seen := map[string]bool{}
	for _, r := range rows {
		if seen[r.point] {
			continue
		}
		seen[r.point] = true
		if len(shown) < maxExposureMounts {
			shown = append(shown, r.point)
		} else {
			more++
		}
	}
	return shown, more
}
