// owners_iterator.go: the daemon's side of the kernel's socket-owner iterator (desktop-split
// 5.4): load the Owners object, attach the iterator, and read one walk of it. owners.go decides
// what a walk's records mean; this file only gets them.
//
// What it does. bpf/owners.bpf.c is a BPF iterator (iter/task_file) that, while a reader walks
// its seq file, runs once over every task's open files and writes one struct owner (24 bytes:
// cookie, exe_ino, exe_dev, pid, pinned by contracts in the C) for each file that is a socket.
// Loading and attaching are separate from the egress program's objects, and the link is not
// pinned: the owner lookup's job owns it and releases it when the run ends (owners.go).
//
// Fail-safe implications. The object is read-only and outside the verdict path: it reports
// which sockets exist and decides nothing. A load or attach failure is returned to the caller
// and is one log line there, never fatal: the owner lookups then run without the iterator.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/cilium/ebpf/link"

	snitchbpf "github.com/norandom/snitch/internal/bpf"
)

const (
	ownerRecord   = 24       // sizeof(struct owner), pinned in bpf/owners.bpf.c
	walkBufSize   = 64 << 10 // one read of the seq file: about 2700 records
	ownersWalkCap = 1 << 20  // records one walk may yield; more is a stream that does not end
)

// ownersWalk opens the iterator's seq file; reading it to the end is one walk.
type ownersWalk func() (io.ReadCloser, error)

// ownersIterator is the loaded iterator as its owner sees it: one open of the seq file per
// walk, and release for when the owner is done.
type ownersIterator struct {
	open    ownersWalk
	release func() error
}

// loadedIterator is a loaded Owners object with its attached iterator; the method values keep
// both alive as long as the owner holds them.
type loadedIterator struct {
	objs snitchbpf.OwnersObjects
	it   *link.Iter
}

func (l *loadedIterator) open() (io.ReadCloser, error) { return l.it.Open() }

// release detaches the link and closes the object; both run, and the first error is kept.
func (l *loadedIterator) release() error {
	err := l.it.Close()
	if oerr := l.objs.Close(); err == nil {
		err = oerr
	}
	return err
}

// loadOwnersIterator loads the Owners object and attaches the iterator; one open of its seq
// file is one walk.
func loadOwnersIterator() (ownersIterator, error) {
	l := &loadedIterator{}
	if err := snitchbpf.LoadOwnersObjects(&l.objs, nil); err != nil {
		return ownersIterator{}, err
	}
	it, err := link.AttachIter(link.IterOptions{Program: l.objs.OwnerOfFile})
	if err != nil {
		_ = l.objs.Close()
		return ownersIterator{}, err
	}
	l.it = it
	return ownersIterator{open: l.open, release: l.release}, nil
}

// loadOwners is the loader the daemon starts its owner lookup with, read once at startup. A
// test swaps it for a stub, so that no test ever loads a kernel object (the seam of
// rules.openMountinfo); the package's tests run one after another.
var loadOwners = loadOwnersIterator

// readOwners reads the iterator's seq file to the end: the kernel runs the program over every
// task's open files while it is read and writes one record per socket, in any chunking, so the
// reader takes whole records whatever a read returns. A trailing part of a record is an error
// (the walk is not trusted), and so is a stream over ownersWalkCap records.
func readOwners(r io.Reader) ([]snitchbpf.OwnersOwner, error) {
	var out []snitchbpf.OwnersOwner
	var rec [ownerRecord]byte
	for {
		_, err := io.ReadFull(r, rec[:])
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		if len(out) >= ownersWalkCap {
			return nil, fmt.Errorf("over %d records", ownersWalkCap)
		}
		out = append(out, decodeOwner(rec))
	}
}

// decodeOwner is struct owner as bpf/owners.bpf.c pins it: cookie, exe_ino, exe_dev, pid.
func decodeOwner(rec [ownerRecord]byte) snitchbpf.OwnersOwner {
	return snitchbpf.OwnersOwner{Cookie: binary.NativeEndian.Uint64(rec[0:8]), ExeIno: binary.NativeEndian.Uint64(rec[8:16]),
		ExeDev: binary.NativeEndian.Uint32(rec[16:20]), Pid: binary.NativeEndian.Uint32(rec[20:24])}
}
