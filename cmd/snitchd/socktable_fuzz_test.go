package main

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	snitchbpf "github.com/norandom/snitch/internal/bpf"
)

// desktop-split 2.3: the two decoders of kernel-written bytes under fuzz, as the testing rule
// asks of every decoder of untrusted input (a ring-buffer record is the same class, and the
// reader says itself that the dump is not trusted). The seeds run as ordinary tests under
// `go test`; scripts/fuzz.sh runs the mutation runs.

// FuzzParseDump: any datagram decodes to a table or to an error, never a panic, and the table
// is exactly what the kernel's layout makes of the whole socket messages before the first
// message that ends the datagram: nothing is added from a message that was refused, or that
// follows one.
// Run: go test -run '^$' -fuzz '^FuzzParseDump$' -fuzztime 60s ./cmd/snitchd/
func FuzzParseDump(f *testing.F) {
	for _, seed := range dumpSeeds() {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		st := newSockTable()
		done, err := parseDump(raw, st.add)
		want, wantDone, refused := modelDump(raw)
		if done != wantDone || (err != nil) != refused || !reflect.DeepEqual(st, want) {
			t.Fatalf("got done %v err %v table %+v %v; the layout says done %v refused %v table %+v %v",
				done, err, st.tcp, st.listening, wantDone, refused, want.tcp, want.listening)
		}
	})
}

// modelDump is a datagram read by the kernel's layout in literals (include/uapi/linux/inet_diag.h,
// the same numbers socktable_test.go builds its fixtures from), independently of the reader:
// the table of the whole socket messages before the first one that ends the datagram (NLMSG_DONE,
// a refusal), and what ended it. A message under 72 bytes is not a socket message.
func modelDump(b []byte) (st sockTable, done, refused bool) {
	st = newSockTable()
	for len(b) >= 16 {
		n := int(binary.NativeEndian.Uint32(b[0:4]))
		if n < 16 || n > len(b) {
			return st, false, true
		}
		payload, kind := b[16:n], binary.NativeEndian.Uint16(b[4:6])
		switch {
		case kind == unix.NLMSG_DONE:
			return st, true, false
		case kind != unix.SOCK_DIAG_BY_FAMILY || len(payload) < 72:
			return st, false, true
		}
		cookie := uint64(binary.NativeEndian.Uint32(payload[44:48])) | uint64(binary.NativeEndian.Uint32(payload[48:52]))<<32
		row := sockRow{cookie: cookie, localPort: binary.BigEndian.Uint16(payload[4:6]), state: payload[1]}
		st.tcp[cookie] = row
		if row.state == 10 { // TCP_LISTEN
			st.listening[row.localPort] = true
		}
		b = b[min((n+3)&^3, len(b)):] // messages are aligned to four bytes inside a datagram
	}
	return st, false, false
}

// FuzzReadOwners: the iterator's stream, read in chunks of any size, gives exactly its whole
// 24-byte records with their fields at the literal offsets of struct owner (bpf/owners.bpf.c:
// cookie 0, exe_ino 8, exe_dev 16, pid 20), or an error for a stream that ends in a cut
// record; never a panic.
// Run: go test -run '^$' -fuzz '^FuzzReadOwners$' -fuzztime 60s ./cmd/snitchd/
func FuzzReadOwners(f *testing.F) {
	stream := walkStream()
	for _, seed := range []struct {
		stream []byte
		chunk  uint16
	}{{stream, 0}, {stream, 1}, {stream, 25}, {stream[:23], 0}, {stream[:24], 96}, {nil, 7}} {
		f.Add(seed.stream, seed.chunk)
	}
	f.Fuzz(func(t *testing.T, stream []byte, size uint16) {
		records, err := readOwners(chunkReader{bytes.NewReader(stream), int(size) % 97}) // 0: whole reads
		checkRecords(t, stream, records, err)
	})
}

// checkRecords holds readOwners to the stream's literal reading: a stream of whole 24-byte
// records under the cap gives exactly those records; one that ends in a cut record, or runs
// over the cap, gives none and an error.
func checkRecords(t *testing.T, stream []byte, records []snitchbpf.OwnersOwner, err error) {
	t.Helper()
	want := literalRecords(stream)
	if len(stream)%24 != 0 || len(want) > 1<<20 {
		if err == nil || records != nil {
			t.Fatalf("a cut or endless stream gave %d records, %v; want none and an error", len(records), err)
		}
		return
	}
	if err != nil || !slices.Equal(records, want) {
		t.Fatalf("%d records, %v; want %d as the stream reads literally", len(records), err, len(want))
	}
}

// literalRecords is the stream as the C pins it: 24-byte records, cookie 0, exe_ino 8,
// exe_dev 16, pid 20, in the host's byte order.
func literalRecords(stream []byte) []snitchbpf.OwnersOwner {
	var out []snitchbpf.OwnersOwner
	for len(stream) >= 24 {
		out = append(out, snitchbpf.OwnersOwner{Cookie: binary.NativeEndian.Uint64(stream[0:8]),
			ExeIno: binary.NativeEndian.Uint64(stream[8:16]), ExeDev: binary.NativeEndian.Uint32(stream[16:20]),
			Pid: binary.NativeEndian.Uint32(stream[20:24])})
		stream = stream[24:]
	}
	return out
}
