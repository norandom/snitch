// Counters reader: the kernel programs' own counters as the status's counters object (5.1).
// Lookups are function values, so the sums and the unavailable cases test without root.
package main

import (
	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/dns"
)

// A snitch_stats slot and the name the status serves it under.
type egressSlot struct {
	name     string
	contract bool // a runtime contract: served under contracts; else under counters
}

// Every snitch_stats slot in enum snitch_stat order (bpf/snitch.bpf.c): the index here is the
// slot, and index order is ABI. Each name carries its section instead of taking it from its
// position in one list: owner_miss (slot 8) follows the four contracts and is still a counter.
// The kernel leaves that slot at zero; the daemon serves its own count of owner misses under
// the name (withOwnerMiss, 2.3).
var egressSlots = []egressSlot{
	{"decisions", false},       // 0: decide() reached the verdict chain
	{"addr_unreadable", false}, // 1: the destination could not be read: allowed, no event
	{"no_exe", false},          // 2: no executable file: program 0
	{"event_lost", false},      // 3: the ring buffer was full: verdict stands, event missing
	{"kill_slot", true},        // 4: contract, the kill slot is readable
	{"control_slot", true},     // 5: contract, the control slot is readable
	{"rule_verdict", true},     // 6: contract, a found rule's verdict is 1 or 2
	{"mode", true},             // 7: contract, the mode is 0 or 1
	{"owner_miss", false},      // 8: parked bytes the daemon could not bind to a program (desktop-split 5.4)
}

// dnsContractNames are the dns_stats entries after dns.StatsCount, in order.
var dnsContractNames = []string{"name_shape", "dot_range"}

// perCPULookup fills out with one value per CPU for a snitch_stats key.
type perCPULookup func(key uint32, out *[]uint64) error

// egressCounters sums every snitch_stats slot over the CPUs: totals since load (5.2). A failed
// lookup of any slot makes the whole section unavailable, never zeros (5.5).
func egressCounters(lookup perCPULookup) api.ProgramCounters {
	out := api.ProgramCounters{Available: true, Counters: map[string]uint64{}, Contracts: map[string]uint64{}}
	for slot, stat := range egressSlots {
		sum, err := slotSum(lookup, uint32(slot))
		if err != nil {
			return unavailable("snitch_stats: " + err.Error())
		}
		if stat.contract {
			out.Contracts[stat.name] = sum
		} else {
			out.Counters[stat.name] = sum
		}
	}
	return out
}

// slotSum adds one snitch_stats slot's values over the CPUs.
func slotSum(lookup perCPULookup, key uint32) (uint64, error) {
	var perCPU []uint64
	if err := lookup(key, &perCPU); err != nil {
		return 0, err
	}
	var sum uint64
	for _, v := range perCPU {
		sum += v
	}
	return sum, nil
}

// dnsContractCounters reports the tap's contracts; an off tap is unavailable with the same
// reason the dns object gives, a failed read with the read's error.
func dnsContractCounters(read func() (dns.Contracts, error), on bool, reason string) api.ProgramCounters {
	if !on {
		return unavailable(reason)
	}
	if read == nil {
		return unavailable("dns_stats: no reader")
	}
	c, err := read()
	if err != nil {
		return unavailable("dns_stats: " + err.Error())
	}
	return api.ProgramCounters{Available: true, Contracts: named(dnsContractNames, []uint64{c.NameShape, c.DotRange})}
}

// egressCounters is the status's egress section from the loaded program's snitch_stats, with
// the daemon's own owner-miss count in place of the reserved slot's zero (desktop-split 2.3).
func (a apiState) egressCounters() api.ProgramCounters {
	if a.egressStats == nil {
		return unavailable("snitch_stats: no reader")
	}
	return withOwnerMiss(egressCounters(a.egressStats), a.ownerMiss())
}

// ownerMiss is the daemon's count of owner misses: zero without owner lookups.
func (a apiState) ownerMiss() uint64 {
	if a.owners == nil {
		return 0
	}
	return a.owners.miss.Load()
}

// ownersCounters is the status's owners section: nil, absent on the wire, without owner lookups.
func (a apiState) ownersCounters() *api.ProgramCounters {
	if a.owners == nil {
		return nil
	}
	return a.owners.counters()
}

// withOwnerMiss serves the daemon's count under owner_miss in the counters of an available
// egress section, in place of what the kernel's reserved slot read: the kernel keeps that slot
// at zero and never counts misses, the daemon does. An unavailable section has no map for it.
func withOwnerMiss(c api.ProgramCounters, miss uint64) api.ProgramCounters {
	if c.Counters != nil {
		c.Counters["owner_miss"] = miss
	}
	return c
}

func countersStatus(egress, dnsTap api.ProgramCounters) *api.CountersStatus {
	return &api.CountersStatus{Egress: egress, DNS: dnsTap}
}

func unavailable(reason string) api.ProgramCounters {
	return api.ProgramCounters{Reason: reason}
}

func named(names []string, values []uint64) map[string]uint64 {
	m := make(map[string]uint64, len(names))
	for i, name := range names {
		m[name] = values[i]
	}
	return m
}
