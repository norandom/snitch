package rules

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
)

// scanidentity_internal_test.go: ScanIdentity reads the mount table once per pass and only as far
// as the pass needs, answers as FS.Identity for the same table, and answers an error when the
// table cannot be read or the pass has ended.

// table is a mount table in memory that counts its opens, the bytes read of it and its closes.
type table struct {
	text                string
	opens, read, closes int
}

func (c *table) open() (io.ReadCloser, error) {
	c.opens++
	return &tableReader{Reader: strings.NewReader(c.text), t: c}, nil
}

type tableReader struct {
	io.Reader
	t *table
}

func (r *tableReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.t.read += n
	return n, err
}
func (r *tableReader) Close() error { r.t.closes++; return nil }

// hostTable is this host's mount table (when own), then rows of the 5000 mounts of a container host.
func hostTable(t testing.TB, own bool) *table {
	t.Helper()
	var sb strings.Builder
	if own {
		f, err := OpenMountinfo()
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(&sb, f)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := range 5000 {
		fmt.Fprintf(&sb, "%d 29 0:%d / /var/lib/containers/storage/overlay/%064x/merged rw,relatime shared:%d - overlay overlay "+
			"rw,lowerdir=/var/lib/containers/storage/overlay/l/%026x,upperdir=/u/%d/diff,workdir=/u/%d/work\n", 1<<30+i, 1000+i, i, 5000+i, i, i, i)
	}
	return &table{text: sb.String()}
}

// someFiles are n regular files on the mounts of the package and of the test's temporary directory.
func someFiles(t testing.TB, n int) []string {
	t.Helper()
	files := []string{"testdata/valid.toml", "testdata/mountinfo"}
	dir := t.TempDir()
	for i := range n - len(files) {
		files = append(files, filepath.Join(dir, strconv.Itoa(i)))
		if err := os.WriteFile(files[len(files)-1], nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return files[:n]
}

// One open for 256 paths, no further than the rows of their mounts, the keys of FS.Identity.
func TestScanIdentityReadsTheTableOnce(t *testing.T) {
	tb := hostTable(t, true)
	identity, done := ScanIdentity(func(string) {}, tb.open)
	plain := identityFunc(func(string) {})
	for _, f := range someFiles(t, 256) {
		got, err := identity(f)
		want, wantErr := plain(f)
		if err != nil || wantErr != nil || got != want {
			t.Fatalf("%s: %+v %v, FS.Identity says %+v %v", f, got, err, want, wantErr)
		}
	}
	own := len(tb.text) - len(hostTable(t, false).text)
	if tb.opens != 1 || tb.read > own+8192 {
		t.Fatalf("%d opens and %d bytes read for 256 paths, want 1 open and no further than this host's %d bytes and a buffer", tb.opens, tb.read, own)
	}
	done()
	if tb.closes != 1 {
		t.Fatalf("done closed the table %d times, want once", tb.closes)
	}
}

// Mounts without a row (a process in another mount namespace) read the table to its end once.
func TestScanIdentityReadsAMissingRowOnce(t *testing.T) {
	tb := hostTable(t, false)
	identity, done := ScanIdentity(func(string) {}, tb.open)
	defer done()
	for _, f := range someFiles(t, 16) {
		if k, err := identity(f); err != nil || k.Dev != statDev(t, f) {
			t.Fatalf("%s: %+v %v, want the stat device", f, k, err)
		}
	}
	if tb.opens != 1 || tb.read != len(tb.text) || tb.closes != 1 {
		t.Fatalf("%d opens, %d of %d bytes, %d closes; want the table read once to its end and closed", tb.opens, tb.read, len(tb.text), tb.closes)
	}
}

// Without a row, or with a malformed one, both fall back to the stat device with the warning.
func TestScanIdentityFallsBackAsIdentityDoes(t *testing.T) {
	_, mnt, _, err := statx("testdata/valid.toml")
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"1 1 0:1 / /nowhere rw - x x rw\n", strconv.FormatUint(mnt, 10) + " 1 eight:one / / rw - x x rw\n"} {
		tb := &table{text: text}
		withMountinfo(t, tb.open)
		want, wantErr := identityFunc(func(string) {})("testdata/valid.toml")
		fallbackWarned = sync.Once{}
		warned := 0
		identity, done := ScanIdentity(func(string) { warned++ }, tb.open)
		got, err := identity("testdata/valid.toml")
		done()
		if err != nil || wantErr != nil || got != want || got.Dev != statDev(t, "testdata/valid.toml") || warned != 1 {
			t.Errorf("table %q: %+v %v (warned %d), FS.Identity says %+v %v", text, got, err, warned, want, wantErr)
		}
	}
}

// Rows are read as devFromMountinfo reads them: a row of fewer than three fields is skipped, and
// the first row of a mount id counts, a malformed one too (which falls back to the stat device),
// whether the lookup stops at the row or an earlier one (procfs has no row) read the whole table.
func TestScanIdentityReadsRowsAsIdentityDoes(t *testing.T) {
	_, mnt, _, err := statx("testdata/valid.toml")
	if err != nil {
		t.Fatal(err)
	}
	id, stat := strconv.FormatUint(mnt, 10), statDev(t, "testdata/valid.toml")
	for _, c := range []struct {
		text string
		dev  uint32
	}{
		{id + " 1\n" + id + " 1 8:1 / / rw - x x rw\n", 8<<20 | 1},                      // a short row first
		{id + " 1 eight:one / / rw - x x rw\n" + id + " 1 8:1 / / rw - x x rw\n", stat}, // a malformed duplicate first
	} {
		tb := &table{text: c.text}
		withMountinfo(t, tb.open)
		want, wantErr := identityFunc(func(string) {})("testdata/valid.toml")
		for _, first := range []string{"", "/proc/self/status"} {
			identity, done := ScanIdentity(func(string) {}, tb.open)
			if first != "" {
				_, _ = identity(first)
			}
			got, err := identity("testdata/valid.toml")
			done()
			if err != nil || wantErr != nil || got != want || got.Dev != c.dev {
				t.Errorf("table %q, after %q: %+v %v, FS.Identity says %+v %v, want device %d", c.text, first, got, err, want, wantErr, c.dev)
			}
		}
	}
}

// A table that cannot be opened or fails before the row, and a pass that has ended, answer an
// error, also for a mount whose row was read before, and nothing falls back to stat.
func TestScanIdentityWithoutATableIsAnError(t *testing.T) {
	broken := errors.New("read failed")
	for what, open := range map[string]func() (io.ReadCloser, error){
		"open fails":    func() (io.ReadCloser, error) { return nil, broken },
		"read fails":    func() (io.ReadCloser, error) { return io.NopCloser(iotest.ErrReader(broken)), nil },
		"line too long": func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(strings.Repeat("x", 1<<17))), nil },
	} {
		warned := 0
		identity, done := ScanIdentity(func(string) { warned++ }, open)
		for range 2 {
			if k, err := identity("testdata/valid.toml"); err == nil || warned != 0 {
				t.Errorf("%s: %+v %v (warned %d), want an error and no fallback", what, k, err, warned)
			}
		}
		done()
	}
	identity, done := ScanIdentity(func(string) {}, hostTable(t, true).open)
	if _, err := identity("testdata/valid.toml"); err != nil {
		t.Fatal(err)
	}
	done()
	if k, err := identity("testdata/valid.toml"); !errors.Is(err, errPassEnded) {
		t.Errorf("after done: %+v %v, want the ended pass's error", k, err)
	}
}

// Each pass reads its own table: a table read for one pass is not used by the next.
func TestEachScanIdentityReadsItsOwnTable(t *testing.T) {
	_, mnt, _, err := statx("testdata/valid.toml")
	if err != nil {
		t.Fatal(err)
	}
	var devs []uint32
	for _, col := range []string{"8:1", "8:2"} {
		identity, done := ScanIdentity(func(string) {}, (&table{text: strconv.FormatUint(mnt, 10) + " 1 " + col + " / / rw - x x rw\n"}).open)
		k, err := identity("testdata/valid.toml")
		done()
		if err != nil {
			t.Fatal(err)
		}
		devs = append(devs, k.Dev)
	}
	if devs[0] != 8<<20|1 || devs[1] != 8<<20|2 {
		t.Fatalf("two passes saw devices %v, want each its own table's", devs)
	}
}

// BenchmarkMountTable: one pass over n paths on a host with 5000 more mounts, with FS.Identity (a
// table read per path) and with ScanIdentity, for paths on this host's mounts and for mounts the
// table has no row for. go test -run '^$' -bench MountTable ./internal/rules
func BenchmarkMountTable(b *testing.B) {
	for _, n := range []int{1, 16, 256} {
		files := someFiles(b, n)
		for _, own := range []bool{true, false} {
			for _, how := range []string{"FS.Identity", "ScanIdentity"} {
				b.Run(fmt.Sprintf("%d-paths/rows-%v/%s", n, own, how), func(b *testing.B) {
					tb := hostTable(b, own)
					prev := openMountinfo
					openMountinfo = tb.open
					defer func() { openMountinfo = prev }()
					for b.Loop() {
						identity, done := identityFunc(func(string) {}), func() {}
						if how == "ScanIdentity" {
							identity, done = ScanIdentity(func(string) {}, tb.open)
						}
						for _, f := range files {
							_, _ = identity(f)
						}
						done()
					}
					b.ReportMetric(float64(tb.opens)/float64(b.N), "reads/pass")
					b.ReportMetric(float64(tb.read)/float64(b.N)/1e6, "MB/pass")
				})
			}
		}
	}
}
