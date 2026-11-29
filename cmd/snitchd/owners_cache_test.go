package main

import (
	"testing"
	"time"

	"github.com/norandom/snitch/internal/api"
	snitchbpf "github.com/norandom/snitch/internal/bpf"
	"github.com/norandom/snitch/internal/rules"
)

// desktop-split 2.4 (Req 5.1, 5.3): the owner job and the path cache. An owner whose pid is gone
// is named by the path remembered for its executable's identity and binds; one nobody ever saw a
// path for stays parked as before; and the paths the job reads from /proc are remembered.
func TestOwnerLookupNamesAGonePidByTheRememberedPath(t *testing.T) {
	r := newOwnersRig(t)
	r.cache.Put(rules.ExeKey{Ino: 99, Dev: 2}, "/opt/tool/bin/tool")
	r.yield(snitchbpf.OwnersOwner{Cookie: 7, ExeIno: 99, ExeDev: 2, Pid: 20}, // gone: remembered, outside the rules file
		snitchbpf.OwnersOwner{Cookie: 8, ExeIno: 7, ExeDev: 1, Pid: 21},  // gone: remembered, the configured program
		snitchbpf.OwnersOwner{Cookie: 9, ExeIno: 5, ExeDev: 3, Pid: 22},  // gone and never seen
		snitchbpf.OwnersOwner{Cookie: 10, ExeIno: 6, ExeDev: 3, Pid: 23}) // alive: /proc names it
	r.cache.Put(rules.ExeKey{Ino: 7, Dev: 1}, "/usr/bin/curl")
	r.exe[23] = "/bin/alive"
	for c := uint64(7); c <= 10; c++ {
		r.table.AddBytes(c, 10, r.clock)
	}
	r.tick(0)
	if got := r.bytesOf(api.UnknownProgram, "/opt/tool/bin/tool", api.OriginEarlier); got != 10 {
		t.Fatalf("a gone pid outside the rules file binds by its remembered path: %d bytes, rows %+v", got, r.rows)
	}
	if got := r.bytesOf("curl", "/usr/bin/curl", api.OriginEarlier); got != 10 {
		t.Fatalf("a gone pid of a configured program binds by its remembered path: %d bytes, rows %+v", got, r.rows)
	}
	if got := r.bytesOf(api.UnknownProgram, "/bin/alive", api.OriginEarlier); got != 10 {
		t.Fatalf("a live pid binds by the path /proc gave: %d bytes, rows %+v", got, r.rows)
	}
	r.parked(1)
	r.counts(1, 3, 0)
	if got := r.cache.Get(rules.ExeKey{Ino: 6, Dev: 3}); got != "/bin/alive" {
		t.Fatalf("the job's /proc read is remembered for the identity: %q", got)
	}
	if got := r.cache.Get(rules.ExeKey{Ino: 5, Dev: 3}); got != "" {
		t.Fatalf("nothing was ever known for this executable: %q", got)
	}
	r.tick(10 * time.Second)
	r.parked(0)
	r.counts(2, 3, 1)
}
