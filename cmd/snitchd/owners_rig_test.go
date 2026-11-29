package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	snitchbpf "github.com/norandom/snitch/internal/bpf"
	"github.com/norandom/snitch/internal/rules"
)

// owners_rig_test.go: the fixture of the owner lookup tests (desktop-split 2.3, Req 5.3, 5.4).
// The iterator is a stub (the records it yields), the socket table a fixture and /proc a map;
// the table is the real one, so a bound cookie is proven in its rows, and the clock is fake.

// ownersRig is an owner lookup over a real table on a fake clock.
type ownersRig struct {
	t          *testing.T
	clock      time.Time
	table      *api.Table
	snap       *snapshot
	stream     []byte // what the stubbed iterator yields: the owner records, encoded
	loadErr    error  // the iterator cannot be loaded
	walkErr    error  // the iterator opens nothing
	releaseErr error
	releases   int // how many times the job ended and released the stubbed iterator
	socks      sockTable
	sockErr    error
	exe        map[uint32]string // /proc/<pid>/exe
	cache      *pathCache        // the paths remembered by executable identity
	logs       []string
	rows       []api.Entry // every row the table reported since the rig was built
	walks      int
	dumps      int
	passes     int
	o          *ownerLookup
}

// ownersSnap maps one executable (inode 7 on device 1) to the configured program curl.
func ownersSnap() *snapshot {
	key := rules.ExeKey{Ino: 7, Dev: 1}
	res := &rules.Resolved{File: &rules.File{Programs: []rules.Program{{Name: "curl", ID: 1}}},
		Programs: map[rules.ExeKey]uint32{key: 1}, Names: map[uint32]string{1: "curl"}, ByID: map[uint32]*rules.Rule{}}
	return &snapshot{res: res, ent: rules.Encode(res)}
}

func newOwnersRig(t *testing.T) *ownersRig {
	t.Helper()
	r := &ownersRig{t: t, clock: t0, snap: ownersSnap(), socks: newSockTable(), exe: map[uint32]string{}, cache: newPathCache(16)}
	r.table = api.NewTable(func() time.Time { return r.clock })
	r.build()
	return r
}

// build (re)makes the lookup over the rig's stubs.
func (r *ownersRig) build() {
	r.t.Helper()
	r.o = newOwnerLookup(ownerDeps{
		parked: r.table.Parked, bind: r.table.BindOwner,
		pass: func(now time.Time) int { r.passes++; return r.table.LookupPass(now) },
		load: func() (ownersIterator, error) {
			if r.loadErr != nil {
				return ownersIterator{}, r.loadErr
			}
			return ownersIterator{release: func() error { r.releases++; return r.releaseErr },
				open: func() (io.ReadCloser, error) {
					r.walks++
					if r.walkErr != nil {
						return nil, r.walkErr
					}
					return io.NopCloser(bytes.NewReader(r.stream)), nil
				}}, nil
		},
		sockets: func() (sockTable, error) { r.dumps++; return r.socks, r.sockErr },
		snap:    func() *snapshot { return r.snap },
		exe:     func(pid uint32) string { return r.exe[pid] },
		paths:   r.cache,
		now:     func() time.Time { return r.clock },
		log:     func(m string) { r.logs = append(r.logs, m) },
	}, t0)
}

// yield makes the stubbed iterator's stream of the given records.
func (r *ownersRig) yield(recs ...snitchbpf.OwnersOwner) {
	r.t.Helper()
	r.stream = nil
	for _, rec := range recs {
		r.stream = append(r.stream, encodeOwner(rec)...)
	}
}

// encodeOwner is one owner record as the iterator writes it, from the layout bpf/owners.bpf.c
// pins, in literals: cookie 0, exe_ino 8, exe_dev 16, pid 20, 24 bytes in all.
func encodeOwner(rec snitchbpf.OwnersOwner) []byte {
	var b [24]byte
	binary.NativeEndian.PutUint64(b[0:8], rec.Cookie)
	binary.NativeEndian.PutUint64(b[8:16], rec.ExeIno)
	binary.NativeEndian.PutUint32(b[16:20], rec.ExeDev)
	binary.NativeEndian.PutUint32(b[20:24], rec.Pid)
	return b[:]
}

// tick advances the clock and runs one tick, collecting the rows the table reports.
func (r *ownersRig) tick(advance time.Duration) {
	r.t.Helper()
	r.clock = r.clock.Add(advance)
	if err := r.o.tick(context.Background()); err != nil {
		r.t.Fatalf("tick: %v", err)
	}
	r.rows = append(r.rows, r.table.Changed(r.clock)...)
}

// row is the row with program, path and origin (nil when there is none).
func (r *ownersRig) row(program, path, origin string) *api.Entry {
	for _, e := range r.rows {
		if e.Program == program && e.Path == path && e.Origin == origin {
			return &e
		}
	}
	return nil
}

func (r *ownersRig) bytesOf(program, path, origin string) uint64 {
	if e := r.row(program, path, origin); e != nil {
		return e.BytesSent
	}
	return 0
}

// parked asserts how many cookies the table has parked.
func (r *ownersRig) parked(n int) {
	r.t.Helper()
	if got := r.table.Parked(); got != n {
		r.t.Fatalf("parked %d cookies, want %d", got, n)
	}
}

func (r *ownersRig) counts(runs, bound, miss uint64) {
	r.t.Helper()
	if o := r.o; o.runs.Load() != runs || o.bound.Load() != bound || o.miss.Load() != miss {
		r.t.Fatalf("runs %d bound %d miss %d, want %d %d %d", o.runs.Load(), o.bound.Load(), o.miss.Load(), runs, bound, miss)
	}
}
