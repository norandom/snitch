package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	snitchbpf "github.com/norandom/snitch/internal/bpf"
	"github.com/norandom/snitch/internal/rules"
)

// pump reads the kernel's events and hands each record to onRecord. It never returns nil:
// that would end the run.
func (d *daemon) pump(ctx context.Context) error {
	go func() { <-ctx.Done(); _ = d.rd.Close() }()
	for {
		rec, err := d.rd.Read()
		if errors.Is(err, ringbuf.ErrClosed) {
			return ctx.Err()
		}
		if err != nil {
			continue
		}
		d.onRecord(rec.RawSample)
	}
}

// onRecord names one event from the current snapshot, prints it, hands it to the API (emit
// never blocks; the API's event alone gets the tunnel class, tunnelfacts.go) and an uncovered
// connection to the learning sink. A record that does not
// decode is counted and skipped; the first one is logged, the rest only counted.
func (d *daemon) onRecord(raw []byte) {
	e, err := decodeEvent(raw)
	if err != nil {
		if d.undecodable.Add(1) == 1 {
			d.log("events: skipping undecodable records (logged once): " + err.Error())
		}
		return
	}
	snap := d.st.current()
	// one lookup per event: the log line, the API event and the learner carry the same name
	// and the same path (the kernel's, /proc's or the remembered one: exePath)
	name := d.dns.nameOf(addrOf(&e), e.Rule)
	fixed := func(netip.Addr, uint32) string { return name }
	exe := onceExe(exeOf)
	fmt.Println(describe(&e, snap, exe, name))
	if d.emit != nil {
		d.emit(d.api.tunnel.mark(withTrace(toEvent(&e, snap, exe, time.Now(), fixed), &e, snap, exeOf), &e))
	}
	if e.Verdict == verdictAllowMonitor && d.sink != nil {
		d.sink(observation(&e, snap, exe, time.Now(), name))
	}
}

// exeOf reads the executable of a live process: /proc/<pid>/exe, "" when the process is gone.
func exeOf(pid uint32) string {
	p, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return ""
	}
	return p
}

// onceExe wraps the pump's /proc delegate for one event: the log line, the API event and the
// learner each resolve the event's path through it, and /proc is read once for all of them, so
// they cannot disagree over a process that exits in between. It is made per event, for the one
// pid the event carries, and not kept.
func onceExe(exe func(uint32) string) func(uint32) string {
	var path string
	read := false
	return func(pid uint32) string {
		if !read {
			path, read = exe(pid), true
		}
		return path
	}
}

// exeKeyOf is the event's executable identity as the kernel reports it: inode and device.
func exeKeyOf(e *snitchbpf.SnitchEvent) rules.ExeKey {
	return rules.ExeKey{Ino: e.ExeIno, Dev: e.ExeDev}
}

// exePath is the one resolution of an event's executable path (Req 5.1), for the log line, the
// API event and the learned observation alike: what the kernel wrote, else the live process's
// through exe, else what the cache remembers for the executable's identity (the process is
// gone), else "". A path the kernel or /proc gave is remembered for the identity.
//
// Known limit: the /proc read is not compared with the event's executable identity, so an exec
// or a pid reuse between the kernel's decision and the read remembers a path under the old
// identity until that identity's next successful lookup (the kernel's path on a later event, or
// a later live read). Only the path can be wrong that way, and what the learned file derives
// from it (the base name of a program nobody configured); never a configured name, a verdict or
// a counter.
func exePath(e *snitchbpf.SnitchEvent, exe func(uint32) string) string {
	if p := pathOf(e); p != "" {
		exePaths.Put(exeKeyOf(e), p)
		return p
	}
	if p := exe(e.Pid); p != "" {
		exePaths.Put(exeKeyOf(e), p)
		return p
	}
	return exePaths.Get(exeKeyOf(e))
}

// describe is the human log line (not a contract):
//
//	DENY (default)  connect pid 4242 curl   tcp -> 9.9.9.9:443  program curl
//	allow (rule)    connect pid 4242 curl   tcp -> 1.1.1.1:443  program curl  rule #1 curl 1.1.1.1/32 tcp 443 allow
func describe(e *snitchbpf.SnitchEvent, snap *snapshot, exe func(uint32) string, name string) string {
	program, _ := programOf(e, snap, exePath(e, exe))
	dest := destination(e)
	if name != "" {
		dest += " (" + name + ")"
	}
	s := fmt.Sprintf("%-23s %-8s pid %-7d %-15s %-4s -> %s  program %s",
		verdictName(e), hookName(e), e.Pid, commOf(e), protoName(e.Proto), dest, program)
	if r := ruleOf(e, snap); r != nil {
		s += "  rule " + ruleText(r)
	}
	return s
}

func destination(e *snitchbpf.SnitchEvent) string {
	return netipJoin(addrOf(e).String(), e.Dport)
}

func netipJoin(addr string, port uint16) string {
	if strings.Contains(addr, ":") {
		return fmt.Sprintf("[%s]:%d", addr, port)
	}
	return fmt.Sprintf("%s:%d", addr, port)
}

// programOf names the program: the configured name for a mapped executable, otherwise path (as
// exePath resolved it: the kernel's, /proc's or the remembered one) marked unknown. known is
// false for the latter, and for a program without any path.
func programOf(e *snitchbpf.SnitchEvent, snap *snapshot, path string) (name string, known bool) {
	if e.Program != 0 && snap != nil {
		if n, ok := snap.res.Names[e.Program]; ok {
			return n, true
		}
	}
	if path == "" {
		return "unknown", false
	}
	return path + " (unknown)", false
}

func ruleOf(e *snitchbpf.SnitchEvent, snap *snapshot) *rules.Rule {
	if e.Rule == 0 || snap == nil {
		return nil
	}
	return snap.res.ByID[e.Rule]
}

// ruleText: "#1 curl 1.1.1.1/32 tcp 443 allow"
func ruleText(r *rules.Rule) string {
	port := "any"
	if len(r.Ports) == 1 {
		port = fmt.Sprint(r.Ports[0])
	} else if len(r.Ports) > 1 {
		port = fmt.Sprintf("%d-%d", r.Ports[0], r.Ports[len(r.Ports)-1])
	}
	return fmt.Sprintf("#%d %s %s %s %s %s", r.ID, r.Program, r.Dest(), protoName(uint8(r.Proto)), port, verdictWord(r.Verdict))
}

func protoName(p uint8) string {
	switch p {
	case 0:
		return "any"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	}
	return fmt.Sprintf("proto%d", p)
}

func verdictWord(v rules.Verdict) string {
	if v == rules.Deny {
		return "deny"
	}
	return "allow"
}

// observation is what the learning sink gets for an uncovered connection. Its path is the
// event's as exePath resolves it, so the learned file names a program outside the rules file by
// the path even when the process was gone; without any path the file keeps the kernel identity.
func observation(e *snitchbpf.SnitchEvent, snap *snapshot, exe func(uint32) string, at time.Time, name string) rules.Observation {
	o := rules.Observation{Exe: exeKeyOf(e), Addr: addrOf(e), Proto: rules.Proto(e.Proto), Port: e.Dport, At: at}
	o.Name = name
	o.Path = exePath(e, exe)
	if e.Program != 0 && snap != nil {
		o.Program = snap.res.Names[e.Program]
	}
	return o
}
