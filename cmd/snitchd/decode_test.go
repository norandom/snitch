package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	snitchbpf "github.com/norandom/snitch/internal/bpf"
	"github.com/norandom/snitch/internal/rules"
)

func rawOf(e snitchbpf.SnitchEvent, extra int) []byte {
	b := make([]byte, eventSize+extra)
	copy(b, (*[eventSize]byte)(unsafe.Pointer(&e))[:])
	return b
}

func setC(dst []int8, s string) {
	for i, c := range []byte(s) {
		dst[i] = int8(c)
	}
}

func sample() snitchbpf.SnitchEvent {
	e := snitchbpf.SnitchEvent{Pid: 4242, ExeIno: 100, ExeDev: 8<<20 | 1, Program: 1, Dport: 443, Family: 2, Proto: 6, Verdict: 1, Rule: 1, Cookie: 77}
	copy(e.Addr[:], []byte{1, 1, 1, 1})
	setC(e.Comm[:], "curl")
	setC(e.Path[:], "/usr/bin/curl")
	// stale bytes after the NUL must be ignored
	for i := len("/usr/bin/curl") + 1; i < 40; i++ {
		e.Path[i] = 'X'
	}
	return e
}

func fakeSnap(t *testing.T) *snapshot {
	t.Helper()
	f, err := rules.Parse(strings.NewReader("[[program]]\nname = \"curl\"\npaths = []\n\n[[rule]]\nprogram = \"curl\"\nto = \"1.1.1.1/32\"\nproto = \"tcp\"\nport = 443\nverdict = \"allow\"\n"), "t")
	if err != nil {
		t.Fatal(err)
	}
	res, _ := rules.Resolve(f, rules.OSFS(func(string) {}))
	return &snapshot{res: res, ent: rules.Encode(res)}
}

func TestDecodeEventIsAFixedLayoutCopy(t *testing.T) {
	e, err := decodeEvent(rawOf(sample(), 0))
	if err != nil {
		t.Fatal(err)
	}
	if e.Pid != 4242 || e.Dport != 443 || e.Rule != 1 || e.Cookie != 77 || addrOf(&e) != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("decoded wrong: %+v", e)
	}
	if pathOf(&e) != "/usr/bin/curl" || commOf(&e) != "curl" {
		t.Fatalf("strings must stop at the NUL: %q %q", pathOf(&e), commOf(&e))
	}
}

// A ring buffer record is exactly the struct's size (the reader's sample length excludes the
// ring's 8-byte alignment); any other length is input the decoder rejects, never a panic (8.3).
func TestDecodeEventRejectsWrongSizes(t *testing.T) {
	full := rawOf(sample(), 1)
	for _, tc := range []struct {
		name string
		raw  []byte
		ok   bool
	}{
		{"exact size", full[:eventSize], true},
		{"size minus one", full[:eventSize-1], false},
		{"size plus one", full, false},
		{"empty", []byte{}, false},
		{"nil", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := decodeEvent(tc.raw)
			if (err == nil) != tc.ok {
				t.Fatalf("len %d: err %v, want ok %v", len(tc.raw), err, tc.ok)
			}
			if !tc.ok && e != (snitchbpf.SnitchEvent{}) {
				t.Fatalf("a rejected record decodes to the zero event, got %+v", e)
			}
		})
	}
}

// The kernel's struct event is the contract: rule is the u32 at byte 64, the socket cookie the
// u64 at byte 72 (after rule and its alignment pad), the path starts at 80, the trace at 336,
// and the whole record is 472 bytes. A binding that puts the cookie anywhere else decodes
// garbage here.
func TestDecodeEventReadsTheCookieAtTheKernelOffset(t *testing.T) {
	const cookieOffset, pathOffset, size = 72, 80, 472
	if eventSize != size {
		t.Fatalf("struct event is %d bytes, the kernel layout says %d", eventSize, size)
	}
	raw := make([]byte, eventSize)
	binary.LittleEndian.PutUint32(raw[64:], 9)
	binary.LittleEndian.PutUint64(raw[cookieOffset:], 0x1122334455667788)
	copy(raw[pathOffset:], "/usr/bin/curl\x00")
	e, err := decodeEvent(raw)
	if err != nil || e.Rule != 9 || e.Cookie != 0x1122334455667788 || pathOf(&e) != "/usr/bin/curl" {
		t.Fatalf("rule %d cookie %#x path %q", e.Rule, e.Cookie, pathOf(&e))
	}
}

// traced is a record whose kernel filled all eight slots with distinct ancestors: TraceLen says
// how many of them count, TraceCut whether the chain goes on above the last.
func traced(n uint8, cut bool) snitchbpf.SnitchEvent {
	e := sample()
	for i := range e.Trace {
		e.Trace[i] = snitchbpf.SnitchTraceSlot{Pid: uint32(1000 + i), ExeIno: uint64(2000 + i), ExeDev: uint32(8<<20 | i)}
	}
	if cut {
		e.TraceCut = 1
	}
	e.TraceLen = n
	return e
}

// The trace sits where the kernel's struct puts it: slot i at 336 + 16*i (pid, dev, ino), the
// count at 464, the cut flag at 465. The bytes are laid out by hand, as the kernel writes them,
// so it is the binding's offsets that are under test.
func TestDecodeEventReadsTheTraceAtTheKernelOffsets(t *testing.T) {
	const traceOffset, slotSize, lenOffset, cutOffset = 336, 16, 464, 465
	raw := make([]byte, eventSize)
	for i := 0; i < 3; i++ {
		slot := raw[traceOffset+slotSize*i:]
		binary.LittleEndian.PutUint32(slot, uint32(100+i))
		binary.LittleEndian.PutUint32(slot[4:], uint32(8<<20|i))
		binary.LittleEndian.PutUint64(slot[8:], uint64(500+i))
	}
	raw[lenOffset], raw[cutOffset] = 3, 1
	e, err := decodeEvent(raw)
	want := []traceStep{{Pid: 100, ExeIno: 500, ExeDev: 8 << 20}, {Pid: 101, ExeIno: 501, ExeDev: 8<<20 | 1},
		{Pid: 102, ExeIno: 502, ExeDev: 8<<20 | 2}}
	if err != nil || !slices.Equal(traceOf(&e), want) || !traceCutOf(&e) {
		t.Fatalf("err %v, trace %+v, cut %v", err, traceOf(&e), traceCutOf(&e))
	}
}

// The trace is the slots the kernel says it filled, nearest ancestor first: none, three or all
// eight (6.1); the flag says the chain goes on above the last slot (6.3). Slots past the length
// are not returned, whatever bytes sit in them.
func TestTraceOfReturnsTheFilledSlots(t *testing.T) {
	for _, tc := range []struct {
		name string
		n    uint8
		cut  bool
	}{
		{"no trace", 0, false},
		{"three slots", 3, false},
		{"three slots, cut", 3, true},
		{"eight slots", 8, false},
		{"eight slots, cut", 8, true},
	} {
		e := traced(tc.n, tc.cut)
		steps := traceOf(&e)
		if len(steps) != int(tc.n) || traceCutOf(&e) != tc.cut {
			t.Fatalf("%s: %d steps, cut %v", tc.name, len(steps), traceCutOf(&e))
		}
		for i, s := range steps {
			want := traceStep{Pid: uint32(1000 + i), ExeIno: uint64(2000 + i), ExeDev: uint32(8<<20 | i)}
			if s != want {
				t.Fatalf("%s: slot %d is %+v, want %+v", tc.name, i, s, want)
			}
		}
	}
}

// The record is input: a length beyond the eight slots that exist is clamped to them, so a
// fuzzed record (or one of a later kernel with a deeper trace) never reads past the array.
func TestTraceOfClampsALengthBeyondTheSlots(t *testing.T) {
	for _, n := range []uint8{9, 255} {
		e := traced(n, false)
		if steps := traceOf(&e); len(steps) != len(e.Trace) {
			t.Fatalf("trace_len %d: %d steps, want the %d slots that exist", n, len(steps), len(e.Trace))
		}
	}
}

func TestDescribeMappedProgramWithRule(t *testing.T) {
	e := sample()
	got := describe(&e, fakeSnap(t), func(uint32) string { return "/proc/says/this" }, "")
	for _, want := range []string{"allow (rule)", "connect", "pid 4242", "curl", "tcp", "1.1.1.1:443", "program curl", "rule #1 curl 1.1.1.1/32 tcp 443 allow"} {
		if !strings.Contains(got, want) {
			t.Fatalf("%q lacks %q", got, want)
		}
	}
	if strings.Contains(got, "/proc/says") || strings.Contains(got, "unknown") {
		t.Fatalf("a mapped program is named, not pathed: %q", got)
	}
}

func TestDescribeUnknownProgramUsesTheKernelPath(t *testing.T) {
	e := sample()
	e.Program, e.Rule, e.Verdict = 0, 0, 0
	setC(e.Path[:], "/tmp/curl-copy\x00")
	got := describe(&e, fakeSnap(t), func(uint32) string { return "/proc/says/this" }, "")
	if !strings.Contains(got, "allow (monitor)") || !strings.Contains(got, "program /tmp/curl-copy (unknown)") || strings.Contains(got, "rule #") {
		t.Fatalf("got %q", got)
	}
}

func TestDescribeFallsBackToProcWhenThePathIsEmpty(t *testing.T) {
	freshPaths(t) // the read below is remembered by identity: keep it from the other tests
	e := sample()
	e.Program, e.Rule = 0, 3
	e.Path = [256]int8{}
	got := describe(&e, fakeSnap(t), func(pid uint32) string { return "/proc/exe/of/" + fmt.Sprint(pid) }, "")
	if !strings.Contains(got, "program /proc/exe/of/4242 (unknown)") || strings.Contains(got, "rule #") {
		t.Fatalf("got %q", got)
	}
	e.ExeIno++ // another executable, whose path nobody saw (2.4: a remembered one would be named)
	gone := describe(&e, nil, func(uint32) string { return "" }, "")
	if !strings.Contains(gone, "program unknown") {
		t.Fatalf("a vanished process without a path is plain unknown: %q", gone)
	}
}

func TestDescribeV6AndSendmsg(t *testing.T) {
	e := sample()
	e.Family, e.Proto, e.Hook, e.Dport, e.Program, e.Rule = 10, 17, 1, 53, 0, 0
	e.Addr = netip.MustParseAddr("2001:db8::1").As16()
	got := describe(&e, nil, func(uint32) string { return "" }, "")
	if !strings.Contains(got, "sendmsg") || !strings.Contains(got, "udp") || !strings.Contains(got, "[2001:db8::1]:53") {
		t.Fatalf("got %q", got)
	}
}

func TestObservationCarriesIdentityPathAndProgram(t *testing.T) {
	e := sample()
	e.Rule, e.Verdict = 0, 0
	at := time.Unix(1_000_000, 0)
	o := observation(&e, fakeSnap(t), func(uint32) string { return "" }, at, "")
	want := rules.Observation{Path: "/usr/bin/curl", Exe: rules.ExeKey{Ino: 100, Dev: 8<<20 | 1}, Program: "curl",
		Addr: netip.MustParseAddr("1.1.1.1"), Proto: rules.TCP, Port: 443, At: at}
	if o != want {
		t.Fatalf("\n got %+v\nwant %+v", o, want)
	}
	e.Program = 0
	e.Path = [256]int8{}
	o = observation(&e, fakeSnap(t), func(uint32) string { return "/from/proc" }, at, "")
	if o.Program != "" || o.Path != "/from/proc" {
		t.Fatalf("unknown program: no name, path from /proc: %+v", o)
	}
	_ = os.Getpid
}

func TestRuleTextSaysAnyForProtoAndPort(t *testing.T) {
	r := &rules.Rule{ID: 7, Program: "any", To: netip.MustParsePrefix("0.0.0.0/0"), Verdict: rules.Deny}
	if got := ruleText(r); got != "#7 any 0.0.0.0/0 any any deny" {
		t.Fatalf("got %q", got)
	}
}
