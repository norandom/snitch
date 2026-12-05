package api

import (
	"fmt"
	"testing"
	"time"
)

// identity_honest_test.go: the honest cases of the executable in the row key, the owners' rows
// beside it, and the table's bound against a user who makes many executables of one path.

// One executable is one row however many processes run it and however often they send.
func TestOneExecutableIsOneRow(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	for i := range 5 {
		e := peerEv("/usr/bin/tool", carrierExe, uint64(10+i), "allow-monitor")
		e.Pid = uint32(100 + i)
		tb.Observe(e)
		tb.AddBytes(e.Cookie, 10, c.now())
		c.advance(time.Second)
	}
	if row := onlyRow(t, tb.Changed(time.Time{})); row.AllowCount != 5 || row.BytesSent != 50 || row.Exe != carrierExe {
		t.Fatalf("one executable's row: %+v", row)
	}
}

// A package upgrade replaces the file: the old processes run the old file, which the kernel now
// names with " (deleted)", and new processes run the new one at the same path. Each file keeps
// its own row; the old file's rows age out as rows do.
func TestUpgradeGivesTheNewFileItsOwnRow(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	before := peerEv("/usr/bin/tool", "8:1:500", 1, "allow-monitor")
	tb.Observe(before)
	tb.AddBytes(1, 100, c.now())
	c.advance(time.Minute)
	tb.Observe(peerEv("/usr/bin/tool (deleted)", "8:1:500", 1, "allow-monitor")) // an old process, its socket
	tb.Observe(peerEv("/usr/bin/tool", "8:1:501", 2, "allow-monitor"))           // a new process
	tb.AddBytes(1, 7, c.now())
	tb.AddBytes(2, 30, c.now())
	rows := tb.Changed(time.Time{})
	got := map[string]uint64{}
	for _, r := range rows {
		got[r.Path+" "+r.Exe] = r.BytesSent
	}
	want := map[string]uint64{"/usr/bin/tool 8:1:500": 100, "/usr/bin/tool (deleted) 8:1:500": 7, "/usr/bin/tool 8:1:501": 30}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("rows by path and executable: %v, want %v", got, want)
	}
}

// Two containers report the same path for two different files: two rows, each with its bytes.
func TestContainersWithOnePathAreTwoRows(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.Observe(peerEv("/usr/bin/curl", "0:61:12", 1, "allow-monitor"))
	tb.Observe(peerEv("/usr/bin/curl", "0:62:12", 2, "allow-monitor"))
	tb.AddBytes(1, 5, c.now())
	tb.AddBytes(2, 6, c.now())
	by := rowsByExe(t, tb.Changed(time.Time{}))
	if len(by) != 2 || by["0:61:12"].BytesSent != 5 || by["0:62:12"].BytesSent != 6 {
		t.Fatalf("container rows: %+v", by)
	}
}

// The rules file joins executables under one name, and the daemon sends a configured program's
// events without an executable: two processes of two files of that name at one path share the
// row, and two paths are two rows as before.
func TestNamedProgramRowsAreKeyedAsBefore(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	for _, path := range []string{"/usr/bin/python3.13", "/usr/bin/python3.13", "/usr/bin/python3.14"} {
		tb.Observe(Event{Program: "python", Path: path, Addr: "1.1.1.1", Port: 443, Protocol: "tcp", Verdict: "allow-rule"})
	}
	rows := tb.Changed(time.Time{})
	if len(rows) != 2 || rows[0].Exe != "" || rows[1].Exe != "" || rows[0].AllowCount+rows[1].AllowCount != 3 {
		t.Fatalf("named rows: %+v", rows)
	}
}

// Owners: two parked sockets of two executables of one path are two rows with their origin; a
// later event of the same cookie takes it to the event's row, the owner's row keeping what came
// before; bytes nobody owned still go to the one unidentified row, which has no executable.
func TestOwnerRowsAreOneExecutablesToo(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.AddBytes(1, 100, c.now())
	tb.AddBytes(2, 40, c.now())
	tb.AddBytes(3, 9, c.now())
	tb.BindOwner(1, UnknownProgram, "/usr/sbin/tailscaled", carrierExe, OriginEarlier, c.now())
	tb.BindOwner(2, UnknownProgram, "/usr/sbin/tailscaled", forgerExe, OriginEarlier, c.now())
	tb.LookupPass(c.now())
	tb.LookupPass(c.now()) // cookie 3 was never found: unresolved
	c.advance(time.Second)
	tb.Observe(carrierEv()) // cookie 1 makes a decision
	tb.AddBytes(1, 24, c.now())
	carrierEarlier := Key{Program: UnknownProgram, Path: "/usr/sbin/tailscaled", Origin: OriginEarlier, Exe: carrierExe}
	forgerEarlier := carrierEarlier
	forgerEarlier.Exe = forgerExe
	for k, want := range map[Key]uint64{carrierEarlier: 100, forgerEarlier: 40, keyOf(carrierEv()): 24, unresolvedKey: 9} {
		if en := tb.m[k]; en == nil || en.bytes != want {
			t.Fatalf("row %+v: %+v, want %d bytes", k, en, want)
		}
	}
	if tb.Len() != 4 || unresolvedKey.Exe != "" {
		t.Fatalf("%d rows, want 4; the unresolved key %+v", tb.Len(), unresolvedKey)
	}
	if row := onlyRowOf(t, tb.Changed(time.Time{}), forgerExe); row.Origin != OriginEarlier || row.Tunnel != "" {
		t.Fatalf("the forger's owner row: %+v", row)
	}
	checkCookies(t, tb)
}

// onlyRowOf is the one row of rows with executable exe.
func onlyRowOf(t *testing.T, rows []Entry, exe string) Entry {
	t.Helper()
	var out []Entry
	for _, r := range rows {
		if r.Exe == exe {
			out = append(out, r)
		}
	}
	return onlyRow(t, out)
}

// A user who makes a new executable per connection, all at one path, grows the table no further
// than its maximum: the least recently active rows are evicted and counted, as for any key.
func TestManyExecutablesOfOnePathStayWithinMax(t *testing.T) {
	c := newClock()
	tb := newTable(c)
	tb.Max = 16
	for i := range 1000 {
		tb.Observe(peerEv("/usr/sbin/tailscaled", fmt.Sprintf("0:44:%d", i), uint64(i+1), "allow-monitor"))
		tb.AddBytes(uint64(i+1), 1, c.now())
		c.advance(time.Millisecond)
	}
	if tb.Len() != 16 || tb.Evictions() != 1000-16 {
		t.Fatalf("%d rows and %d evictions, want 16 and %d", tb.Len(), tb.Evictions(), 1000-16)
	}
	checkCookies(t, tb)
}
