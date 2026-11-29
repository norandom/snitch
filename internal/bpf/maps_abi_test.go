// The Snitch object's maps, read from the object without root: how many entries each map the C
// declares holds, pinned by name. An entry count is ABI: desktop-split's Revalidation Triggers
// name the ring-buffer size, and a counter added to snitch_stats changes SS_MAX and this table
// with it. An external test package like abi_test.go, which pins the structs; this pins the maps.
package bpf_test

import (
	"strings"
	"testing"
)

// mapEntries is every map bpf/snitch.bpf.c declares, with the entry count its C says: events is
// the ring buffer, 2 MiB since the trace (6.1: about 4400 records of 472 bytes); snitch_stats one
// per-CPU slot per counter, SS_MAX (CONTRACT_CONST in the C); programs and rules hold a host's
// configured set; control and kill are one slot each.
var mapEntries = map[string]uint32{
	"events":       1 << 21,
	"programs":     4096,
	"rules":        65536,
	"control":      1,
	"kill":         1,
	"bytes":        65536,
	"snitch_stats": 9,
}

// TestABIMapEntries checks every declared map against the table, and the table against the
// object: a map without a row, or a row without a map, fails too.
func TestABIMapEntries(t *testing.T) {
	snitch, _ := loadSpecs(t)
	declared := 0
	for name, m := range snitch.Maps {
		if strings.HasPrefix(name, ".") {
			continue // the object's data sections (globals), listed beside the maps
		}
		declared++
		want, ok := mapEntries[name]
		if !ok {
			t.Errorf("map %s is in the object and not in the table: a new map changes the table with it", name)
			continue
		}
		if m.MaxEntries != want {
			t.Errorf("map %s holds %d entries, the C says %d", name, m.MaxEntries, want)
		}
	}
	if declared != len(mapEntries) {
		t.Errorf("the object declares %d maps, the table %d", declared, len(mapEntries))
	}
	for name := range mapEntries {
		if _, ok := snitch.Maps[name]; !ok {
			t.Errorf("map %s of the table is missing from the object", name)
		}
	}
}
