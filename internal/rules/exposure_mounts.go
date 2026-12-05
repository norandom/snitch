package rules

// exposure_mounts.go: the mount table as Exposures reads it, and the overlayfs decision.
// What the table shows of an overlay, as observed on Linux 7.3 (an unprivileged user namespace,
// two tmpfs lower layers): the super options list lowerdir (layers joined by ':'), upperdir and
// xino when it differs from the kernel's default (CONFIG_OVERLAY_FS_XINO_AUTO); so an absent
// xino can mean on or off and is answered "may". Layer paths are as the mounter gave them, in
// the mounter's namespace; a layer is placed on the mount whose mount point is its longest
// prefix in this table (of stacked mounts the later row, the one on top), which another
// namespace can get wrong. A layer on btrfs or on another overlay makes the overlay "may".
//
// Fail-safe implications: none on kernel egress; read by Exposures only.

import (
	"bufio"
	"errors"
	"io"
	"path"
	"strings"
)

// errBudget is a read stopped by the caller's time budget.
var errBudget = errors.New("over the time budget")

// budgetRows is how many rows are read between two asks of the budget.
const budgetRows = 1024

// maxMountinfoLine is the longest mountinfo row read: an overlay with hundreds of layers
// writes rows of several KiB, beyond bufio's default token size.
const maxMountinfoLine = 1 << 20

// mountRow is what Exposures needs of one mountinfo row.
type mountRow struct {
	dev    uint32
	point  string // unescaped
	fstype string
	super  string // the super options, escaped as the kernel prints them
}

type mountTable struct {
	byPoint map[string]mountRow // mount point -> its row; of stacked mounts the later row
	byDev   map[uint32][]mountRow
}

// readMounts reads the whole table, asking expired every budgetRows rows; malformed rows are
// skipped, as devFromMountinfo skips them.
func readMounts(open func() (io.ReadCloser, error), expired func() bool) (*mountTable, error) {
	f, err := open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	t := &mountTable{byPoint: map[string]mountRow{}, byDev: map[uint32][]mountRow{}}
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, maxMountinfoLine)
	for n := 1; sc.Scan(); n++ {
		if n%budgetRows == 0 && expired() {
			return nil, errBudget
		}
		if r, ok := parseMountRow(sc.Text()); ok {
			t.byPoint[r.point] = r
			t.byDev[r.dev] = append(t.byDev[r.dev], r)
		}
	}
	return t, sc.Err()
}

// parseMountRow reads "id parent major:minor root point opts [optional...] - fstype source super".
func parseMountRow(line string) (mountRow, bool) {
	f := strings.Fields(line)
	sep := -1
	for i := 6; i < len(f); i++ {
		if f[i] == "-" {
			sep = i
			break
		}
	}
	if sep < 0 || sep+1 >= len(f) {
		return mountRow{}, false
	}
	dev, err := devColumn(f[2], 0)
	if err != nil {
		return mountRow{}, false
	}
	r := mountRow{dev: dev, point: unescapeOctal(f[4]), fstype: f[sep+1]}
	if sep+3 < len(f) {
		r.super = f[sep+3]
	}
	return r, true
}

// overlayShare decides an overlay: exposed unless all its layers are placed on one filesystem
// that is neither btrfs nor an overlay; can only with the layers on several filesystems and
// xino=off.
func (t *mountTable) overlayShare(ovl mountRow) (exposed, can bool, why string) {
	layers, xino := overlayOptions(ovl.super)
	devs := map[uint32]bool{}
	for _, l := range layers {
		r, ok := t.holder(l)
		if !ok || r.dev == ovl.dev {
			return true, false, "overlay whose layers are not in this mount table"
		}
		switch r.fstype {
		case "btrfs":
			return true, false, "overlay with a layer on btrfs"
		case "overlay":
			return true, false, "overlay with a layer on another overlay"
		}
		devs[r.dev] = true
	}
	switch {
	case len(layers) == 0:
		return true, false, "overlay whose layers are not in this mount table"
	case len(devs) == 1:
		return false, false, ""
	case xino == "off":
		return true, true, "overlay over several filesystems with xino=off"
	case xino == "":
		return true, false, "overlay over several filesystems, xino at the kernel's default"
	}
	return true, false, "overlay over several filesystems with xino=" + xino + ", unique unless inode numbers overflow"
}

// overlayOptions is the layer paths (lower, data-only and upper) and the xino value.
func overlayOptions(super string) (layers []string, xino string) {
	for _, opt := range strings.Split(super, ",") {
		key, val, _ := strings.Cut(opt, "=")
		switch key {
		case "lowerdir":
			for _, l := range strings.Split(val, ":") {
				if l != "" {
					layers = append(layers, unescapeOctal(l))
				}
			}
		case "lowerdir+", "datadir+", "upperdir":
			layers = append(layers, unescapeOctal(val))
		case "xino":
			xino = val
		}
	}
	return layers, xino
}

// holder is the row of the longest mount point that is a prefix of the absolute path p: a
// lookup per directory from p up to "/".
func (t *mountTable) holder(p string) (mountRow, bool) {
	if !strings.HasPrefix(p, "/") {
		return mountRow{}, false
	}
	for q := path.Clean(p); ; q = path.Dir(q) {
		if r, ok := t.byPoint[q]; ok {
			return r, true
		}
		if q == "/" {
			return mountRow{}, false
		}
	}
}

// unescapeOctal undoes the kernel's \ooo escapes in mountinfo (space, tab, newline, backslash,
// and in options also ',' and '=').
func unescapeOctal(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && isOctal(s[i+1]) && isOctal(s[i+2]) && isOctal(s[i+3]) {
			b.WriteByte((s[i+1]-'0')<<6 | (s[i+2]-'0')<<3 | (s[i+3] - '0'))
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isOctal(c byte) bool { return c >= '0' && c <= '7' }
