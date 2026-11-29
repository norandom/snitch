package main

import (
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"

	snitchbpf "github.com/norandom/snitch/internal/bpf"
)

// eventSize is the kernel struct's size; a ring buffer record is exactly that long.
const eventSize = int(unsafe.Sizeof(snitchbpf.SnitchEvent{}))

const (
	verdictAllowMonitor = 0 // no rule, monitor mode: what learning records
	hookSendmsg         = 1
)

var verdicts = [...]string{"allow (monitor)", "allow (rule)", "DENY (rule)", "DENY (default)",
	"allow (local net)", "allow (heartbeat stale)", "allow (kill switch)"}

// decodeEvent copies a ring buffer record into the generated struct (same layout as the C
// struct, host byte order), without reflection. A record is input: any size other than the
// struct's is an error, not a panic.
func decodeEvent(raw []byte) (snitchbpf.SnitchEvent, error) {
	var e snitchbpf.SnitchEvent
	if len(raw) != eventSize {
		return e, fmt.Errorf("event record of %d bytes, want %d", len(raw), eventSize)
	}
	copy((*[eventSize]byte)(unsafe.Pointer(&e))[:], raw)
	return e, nil
}

// addrOf is the destination; v4 lives in the first four bytes (the kernel already unmapped
// v4-mapped v6 addresses and set the family accordingly).
func addrOf(e *snitchbpf.SnitchEvent) netip.Addr {
	if e.Family == unix.AF_INET {
		return netip.AddrFrom4([4]byte(e.Addr[:4]))
	}
	return netip.AddrFrom16(e.Addr)
}

// pathOf is the exe path the kernel wrote, up to its NUL; the bytes after it are stale ring
// buffer memory and must not be read.
func pathOf(e *snitchbpf.SnitchEvent) string { return cstring(e.Path[:]) }

func commOf(e *snitchbpf.SnitchEvent) string { return cstring(e.Comm[:]) }

// traceDepth is the trace's fixed depth (TRACE_DEPTH in bpf/snitch.bpf.c): the ancestor slots
// a record has.
const traceDepth = len(snitchbpf.SnitchEvent{}.Trace)

// traceStep is one ancestor of the connecting process as the kernel recorded it at the moment
// of the decision: its process id and the identity of its executable, the programs map's key.
// Raw on purpose; naming an ancestor is a later step of the daemon.
type traceStep struct {
	Pid    uint32
	ExeIno uint64
	ExeDev uint32
}

// traceOf is the trace's slots the kernel filled, nearest ancestor first, or nil without a
// trace. The record is input: a length beyond the slots that exist is clamped to them, so a
// fuzzed record (or one of a later kernel with a deeper trace) never reads past the array. The
// slots past the length are not returned: they are stale ring buffer memory.
func traceOf(e *snitchbpf.SnitchEvent) []traceStep {
	n := min(int(e.TraceLen), traceDepth)
	if n == 0 {
		return nil
	}
	steps := make([]traceStep, n)
	for i := range steps {
		s := &e.Trace[i]
		steps[i] = traceStep{Pid: s.Pid, ExeIno: s.ExeIno, ExeDev: s.ExeDev}
	}
	return steps
}

// traceCutOf says the chain of ancestors goes on above the last slot: the kernel stopped at the
// trace's fixed depth (6.3). The kernel writes 0 or 1 into the flag.
func traceCutOf(e *snitchbpf.SnitchEvent) bool { return e.TraceCut != 0 }

func hookName(e *snitchbpf.SnitchEvent) string {
	if e.Hook == hookSendmsg {
		return "sendmsg"
	}
	return "connect"
}

func verdictName(e *snitchbpf.SnitchEvent) string {
	if int(e.Verdict) < len(verdicts) {
		return verdicts[e.Verdict]
	}
	return "?"
}

// cstring turns a NUL-terminated C char array (int8 in Go) into a string.
func cstring(c []int8) string {
	n := 0
	for n < len(c) && c[n] != 0 {
		n++
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(c[i])
	}
	return string(b)
}
