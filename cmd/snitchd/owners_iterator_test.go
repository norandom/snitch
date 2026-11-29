package main

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"testing/iotest"

	snitchbpf "github.com/norandom/snitch/internal/bpf"
)

// desktop-split 2.3: reading one walk of the iterator. The seq file yields the records in any
// chunking, so the reader takes whole records whatever a read returns, and trusts nothing else.

// chunkReader hands out at most n bytes per read (n is 0 for the plain reader).
type chunkReader struct {
	r io.Reader
	n int
}

func (c chunkReader) Read(p []byte) (int, error) {
	if c.n > 0 && len(p) > c.n {
		p = p[:c.n]
	}
	return c.r.Read(p)
}

// endless is a stream of empty records that never ends.
type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

var walkRecords = []snitchbpf.OwnersOwner{{Cookie: 1<<40 + 5, ExeIno: 7, ExeDev: 3, Pid: 42},
	{Cookie: 1 << 63, ExeIno: 8, ExeDev: 4, Pid: 43}, {Cookie: 9, ExeIno: 0, ExeDev: 0, Pid: 0}}

func walkStream() []byte {
	var b []byte
	for _, rec := range walkRecords {
		b = append(b, encodeOwner(rec)...)
	}
	return b
}

// Byte by byte, in ones more than a record, or whole: the same records, each field where the C
// pinned it; an empty walk is no record and no error.
func TestReadOwnersTakesWholeRecordsInAnyChunking(t *testing.T) {
	stream := walkStream()
	for _, n := range []int{0, 1, 7, 23, 24, 25, 100} {
		got, err := readOwners(chunkReader{bytes.NewReader(stream), n})
		if err != nil || len(got) != len(walkRecords) {
			t.Fatalf("chunks of %d: %d records, %v", n, len(got), err)
		}
		for i, rec := range walkRecords {
			if got[i] != rec {
				t.Fatalf("chunks of %d: record %d is %+v, want %+v", n, i, got[i], rec)
			}
		}
	}
	if got, err := readOwners(bytes.NewReader(nil)); err != nil || len(got) != 0 {
		t.Fatalf("an empty walk: %+v %v", got, err)
	}
}

// The record is exactly 24 bytes, as the C pins it: one is one record with its fields where
// they were written, and 23 bytes are a cut record.
func TestReadOwnersRecordIsExactly24Bytes(t *testing.T) {
	stream := walkStream()
	if got, err := readOwners(bytes.NewReader(stream[:24])); err != nil || len(got) != 1 || got[0] != walkRecords[0] {
		t.Fatalf("one record of 24 bytes: %+v %v", got, err)
	}
	if _, err := readOwners(bytes.NewReader(stream[:23])); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("23 bytes: %v, want unexpected EOF", err)
	}
}

// A record cut short, a read that fails, and a stream over the cap are errors: a partial walk
// is not trusted and a kernel that does not end cannot grow the daemon.
func TestReadOwnersRefusesWhatIsNotWhole(t *testing.T) {
	stream := walkStream()
	if _, err := readOwners(bytes.NewReader(stream[:len(stream)-1])); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("a record cut short: %v, want unexpected EOF", err)
	}
	if _, err := readOwners(iotest.ErrReader(errors.New("EIO"))); err == nil || err.Error() != "EIO" {
		t.Fatalf("a failed read: %v, want EIO", err)
	}
	if _, err := readOwners(endless{}); err == nil || err.Error() != "over 1048576 records" {
		t.Fatalf("a stream that does not end: %v", err)
	}
}
