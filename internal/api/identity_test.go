package api

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/norandom/snitch/internal/contract"
	"github.com/norandom/snitch/internal/contract/contracttest"
)

// identity_test.go: a row is one executable's (Event.Exe in the key). The shared-row forgery of
// desktop-split 5.3: a process that reports an unnamed carrier's path (its own binary mounted
// over that path in a private mount namespace) and sends to one of the carrier's peers.

const (
	carrierExe = "0:31:1201" // the carrier's executable as the kernel reports it
	forgerExe  = "0:44:77"   // the forger's binary, mounted over the carrier's path
)

// peerEv is an event of a program outside the rules file at path, to the carrier's peer.
func peerEv(path, exe string, cookie uint64, verdict string) Event {
	return Event{Program: UnknownProgram, Path: path, Exe: exe, Addr: "203.0.113.9", Port: 41641, Protocol: "udp",
		Verdict: verdict, Cookie: cookie}
}

func carrierEv() Event {
	e := peerEv("/usr/sbin/tailscaled", carrierExe, 1, "allow-monitor")
	e.Comm, e.Tunnel = "tailscaled", TunnelTransport
	return e
}

func forgerEv() Event {
	e := peerEv("/usr/sbin/tailscaled", forgerExe, 2, "allow-monitor")
	e.Comm = "x"
	return e
}

// rowsByExe is rows by their executable; it fails on two rows of one executable.
func rowsByExe(t *testing.T, rows []Entry) map[string]Entry {
	t.Helper()
	out := map[string]Entry{}
	for _, r := range rows {
		if _, dup := out[r.Exe]; dup {
			t.Fatalf("two rows of executable %q: %+v", r.Exe, rows)
		}
		out[r.Exe] = r
	}
	return out
}

// totals is the bytes of rows with transport and without it.
func totals(rows []Entry) (all, ordinary uint64) {
	for _, r := range rows {
		all += r.BytesSent
		if r.Tunnel != TunnelTransport {
			ordinary += r.BytesSent
		}
	}
	return all, ordinary
}

// The forgery: the forger's events never reach the carrier's row, so they flip no class, and its
// bytes stay on its own ordinary row whichever event came last; the totals with and without
// transport are each right, in the summary and in every window.
func TestForgedPathNeverSharesTheCarriersRow(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.Observe(carrierEv())
	tb.AddBytes(1, 1000, c.now())
	c.advance(time.Second)
	tb.Observe(forgerEv())
	tb.AddBytes(2, 300, c.now())
	c.advance(time.Second)
	tb.Observe(carrierEv()) // the carrier's event is the latest: the forger's bytes stay ordinary
	tb.AddBytes(2, 200, c.now())
	tb.AddBytes(1, 24, c.now())
	views := [][]Entry{tb.Changed(time.Time{})}
	for _, w := range Windows {
		views = append(views, snapshot(t, tb, w))
	}
	for _, rows := range views {
		by := rowsByExe(t, rows)
		carrier, forger := by[carrierExe], by[forgerExe]
		if len(by) != 2 || carrier.Tunnel != TunnelTransport || carrier.BytesSent != 1024 || forger.Tunnel != "" || forger.BytesSent != 500 {
			t.Fatalf("rows %+v: want the carrier's transport with 1024 bytes and the forger's ordinary 500", rows)
		}
		if all, ordinary := totals(rows); all != 1524 || ordinary != 500 {
			t.Fatalf("totals %d with transport and %d without, want 1524 and 500", all, ordinary)
		}
	}
}

// What a row carried before for both executables is now each one's: verdict, process name,
// trace and counts.
func TestEachExecutableKeepsItsVerdictCommTraceAndCounts(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	carrier := carrierEv()
	carrier.Trace = designTrace
	tb.Observe(carrier)
	forger := forgerEv()
	forger.Verdict, forger.Comm, forger.Trace = "deny-default", "evil", []TraceStep{{Pid: 9}}
	for range 3 {
		c.advance(time.Second)
		tb.Observe(forger)
	}
	by := rowsByExe(t, tb.Changed(time.Time{}))
	ownFacts(t, by[carrierExe], Entry{Verdict: "allow-monitor", Comm: "tailscaled", Trace: designTrace, AllowCount: 1})
	ownFacts(t, by[forgerExe], Entry{Verdict: "deny-default", Comm: "evil", Trace: forger.Trace, DenyCount: 3})
}

// ownFacts fails unless row has want's verdict, process name, trace and counts.
func ownFacts(t *testing.T, row, want Entry) {
	t.Helper()
	got := Entry{Verdict: row.Verdict, Comm: row.Comm, Trace: row.Trace, AllowCount: row.AllowCount, DenyCount: row.DenyCount}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("row %+v: want %+v", row, want)
	}
}

// The forger's events do not move the carrier's dedupe anchor: a carrier event a full window after
// its last one is fresh, so subscribers hear of it, however recently the forger sent.
func TestForgerCannotSilenceTheCarriersEvents(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	carrier := carrierEv()
	carrier.Tunnel = ""
	forger := forgerEv()
	tb.Observe(carrier)
	c.advance(tb.Dedupe)
	if !tb.Observe(forger) {
		t.Fatal("the forger's first event is fresh")
	}
	c.advance(time.Second)
	if !tb.Observe(carrier) {
		t.Fatal("the carrier's event a window after its last one must be fresh")
	}
}

// The wire: a row of a program outside the rules file carries its executable last, a configured
// program's row and a row without an executable carry none, and a line of an older daemon (no
// exe) decodes to the same key as before.
func TestExeClosesEventAndRow(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.Observe(carrierEv())
	tb.Observe(ev("curl", "1.1.1.1", 443, "allow-rule"))
	rows := tb.Changed(time.Time{})
	if b := encoded(t, rows); !strings.Contains(b, `"tunnel":"transport","exe":"0:31:1201"}`) || strings.Count(b, `"exe"`) != 1 {
		t.Fatalf("rows: %s", b)
	}
	if b := string(Encode(carrierEv())); !strings.HasSuffix(b, `"tunnel":"transport","exe":"0:31:1201"}`+"\n") {
		t.Fatalf("event: %s", b)
	}
	var old Event
	if err := json.Unmarshal([]byte(`{"type":"event","program":"unknown","path":"/usr/bin/x","addr":"1.1.1.1","port":1,"protocol":"udp"}`), &old); err != nil || keyOf(old).Exe != "" {
		t.Fatalf("an older daemon's event: %+v %v", keyOf(old), err)
	}
}

// Only a program outside the rules file is keyed by its executable: what the rules file joins
// under one name stays joined, and a named owner or event with an executable is a defect.
func TestExeOnlyForProgramsOutsideTheRulesFile(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.AddBytes(5, 1, c.now())
	contracttest.Panics(t, contract.Precondition, func() { tb.BindOwner(5, "sshd", "/usr/sbin/sshd", carrierExe, OriginEarlier, c.now()) })
	named := ev("python", "1.1.1.1", 443, "allow-rule")
	named.Exe = carrierExe
	contracttest.Panics(t, contract.Precondition, func() { tb.Observe(named) })
	if tb.Len() != 0 {
		t.Fatalf("a refused call changed the table: %d rows", tb.Len())
	}
}
