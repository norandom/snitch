package rules

// scanidentity.go: ScanIdentity, an executable identity for one pass over many paths (the
// daemon's tunnel scan, desktop-split 5.1). FS.Identity opens /proc/self/mountinfo for every path
// and reads it up to the path's mount, or to its end when the mount has no row (a process in
// another mount namespace); a pass that asks for hundreds of paths on a host with thousands of
// mounts reads the table hundreds of times. ScanIdentity opens it once per pass and reads each
// row at most once, only as far as the pass needs.
//
// Fail-safe implications: none on kernel egress. Nothing here loads a rule or a map; a key is
// FS.Identity's for the same mount table, and a table that cannot be read makes the identities
// that need it an error, never a guess.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
)

// ScanIdentity is an identity over one read of the mount table, and done, which ends the pass
// and closes the table. open is called once, by the first call that needs a device; a call reads
// on from where the last one stopped until it finds the row of its mount id or the table's end,
// and keeps the rows it passed for later calls. So a pass reads the table at most once whatever
// the number of paths, where FS.Identity reads it up to the row, or to its end when there is
// none, for every path.
//
// The rows are not read again during the pass, and a row can be read before the statx of the
// call that uses it. So a mount of the daemon's namespace unmounted during the pass, whose id the
// kernel then gives to a new mount (ids are global and the lowest free one is taken first, so the
// new mount can be in any namespace: a user who unmounts their own stick through udisks can take
// the freed id with a FUSE mount in a user namespace), answers with the old mount's device. The
// key is then the new file's inode on the unmounted mount's device, and matches a listed file
// only if that file lives on that device. FS.Identity has no such window for a file whose mount
// stays pinned from its statx to its read (an open descriptor, the executable of a process while
// it runs): it reads the table after its statx, and a pinned mount's id is not given to another.
// The window lasts until done; the next pass makes a new function. The daemon uses this identity
// for the tunnel classification only, which informs counting and no verdict: the worst case is a
// wrong carrier, or a wrong count, in what the clients show. A mount id with no row, or with a malformed one, falls back to the stat device as
// FS.Identity does, under the same once-per-process warning. Once the table cannot be opened or
// read, and after done, every call is an error, where FS.Identity falls back.
func ScanIdentity(warn func(string), open func() (io.ReadCloser, error)) (identity func(string) (ExeKey, error), done func()) {
	t := &lazyTable{open: open, rows: map[string]string{}}
	return identityOver(warn, t.dev), t.close
}

// errPassEnded is the table of a pass after done.
var errPassEnded = errors.New("the pass has ended")

// tableError is a mount table that could not be read: identityOver answers it with an error,
// not with the stat device.
type tableError struct{ err error }

func (e tableError) Error() string { return "mount table not read: " + e.err.Error() }
func (e tableError) Unwrap() error { return e.err }

// lazyTable is the mount table of one pass, read row by row as lookups need it.
type lazyTable struct {
	mu    sync.Mutex
	open  func() (io.ReadCloser, error)
	f     io.ReadCloser
	sc    *bufio.Scanner
	rows  map[string]string // mount id -> major:minor column of its first row, as devFromMountinfo reads it
	ended bool              // the table was read to its end
	err   error             // the open or a read failed, or the pass ended: every later lookup fails
}

// dev is the device of mount id mnt: a tableError once the table failed or the pass ended, an
// error the caller falls back from when the whole table has no row for it or the row is malformed.
func (t *lazyTable) dev(mnt uint64) (uint32, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	id := strconv.FormatUint(mnt, 10)
	for {
		if t.err != nil {
			return 0, tableError{t.err}
		}
		if col, ok := t.rows[id]; ok {
			return devColumn(col, mnt)
		}
		if t.ended {
			return 0, fmt.Errorf("mountinfo has no row for mount id %d", mnt)
		}
		t.next()
	}
}

// next reads one row, opening the table first, or marks the end or the failure; a row of fewer
// than three fields is skipped, as devFromMountinfo skips it.
func (t *lazyTable) next() {
	if t.sc == nil {
		f, err := t.open()
		if err != nil {
			t.err = err
			return
		}
		t.f, t.sc = f, bufio.NewScanner(f)
	}
	if !t.sc.Scan() {
		t.ended, t.err = true, t.sc.Err()
		t.closeFile()
		return
	}
	if fields := strings.Fields(t.sc.Text()); len(fields) >= 3 {
		if _, seen := t.rows[fields[0]]; !seen {
			t.rows[fields[0]] = fields[2]
		}
	}
}

// close ends the pass: the table is closed and every later lookup fails.
func (t *lazyTable) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closeFile()
	if t.err == nil {
		t.err = errPassEnded
	}
}

func (t *lazyTable) closeFile() {
	if t.f != nil {
		_ = t.f.Close()
		t.f = nil
	}
}
