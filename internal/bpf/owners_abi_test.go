// The Owners object's ABI, read from its BTF without root (desktop-split 5.4): the record the
// socket-owner iterator writes has the layout the C contracts pin, the object is one task_file
// iterator and nothing else, and its program references no map, which is what makes it
// read-only by construction. An external test package like abi_test.go, which loads the other
// two objects; this one keeps the iterator's ABI together.
package bpf_test

import (
	"fmt"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/norandom/snitch/internal/bpf"
)

// struct owner as bpf/owners.bpf.c pins it (CONTRACT_SIZE, CONTRACT_OFFSET). The daemon's
// decoder of the iterator's seq file reads fixed offsets, so the numbers are written here too,
// not only in the C: a regenerated object with another layout fails here until the decoder
// follows.
const (
	ownerSize         = 24
	ownerCookieOffset = 0
	ownerExeInoOffset = 8
	ownerExeDevOffset = 16
	ownerPidOffset    = 20
)

func loadOwners(t *testing.T) *ebpf.CollectionSpec {
	t.Helper()
	spec, err := bpf.LoadOwners()
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

// layoutError names the member and both sides, so a failure says which number drifted.
func layoutError(what string, got, want uintptr) error {
	if got == want {
		return nil
	}
	return fmt.Errorf("%s: %d, the contract says %d", what, got, want)
}

func TestOwnersRecordLayout(t *testing.T) {
	spec := loadOwners(t)
	var rec *btf.Struct
	if err := spec.Types.TypeByName("owner", &rec); err != nil {
		t.Fatalf("struct owner: %v", err)
	}
	var daemon bpf.OwnersOwner
	for _, err := range []error{
		layoutError("sizeof(struct owner) in the kernel's BTF", uintptr(rec.Size), ownerSize),
		layoutError("sizeof(struct owner) in the daemon's Go view", unsafe.Sizeof(daemon), ownerSize),
	} {
		if err != nil {
			t.Error(err)
		}
	}
	offsets := map[string]uintptr{} // member -> byte offset in the kernel's BTF
	for _, m := range rec.Members {
		offsets[m.Name] = uintptr(m.Offset / 8)
	}
	want := []struct {
		name          string
		contract, dao uintptr
	}{
		{"cookie", ownerCookieOffset, unsafe.Offsetof(daemon.Cookie)},
		{"exe_ino", ownerExeInoOffset, unsafe.Offsetof(daemon.ExeIno)},
		{"exe_dev", ownerExeDevOffset, unsafe.Offsetof(daemon.ExeDev)},
		{"pid", ownerPidOffset, unsafe.Offsetof(daemon.Pid)},
	}
	if len(offsets) != len(want) {
		t.Fatalf("struct owner has %d members in the kernel's BTF, the contract %d", len(offsets), len(want))
	}
	for _, w := range want {
		for _, err := range []error{
			layoutError("offsetof(struct owner, "+w.name+") in the kernel's BTF", offsets[w.name], w.contract),
			layoutError("offsetof(struct owner, "+w.name+") in the daemon's Go view", w.dao, w.contract),
		} {
			if err != nil {
				t.Error(err)
			}
		}
	}
}

// One program, the task_file iterator: the only kind that walks every task's open files, and a
// tracing program, which has no verdict to return.
func TestOwnersIsOneTaskFileIterator(t *testing.T) {
	spec := loadOwners(t)
	if len(spec.Programs) != 1 {
		t.Fatalf("the Owners object must hold exactly one program, it holds %d", len(spec.Programs))
	}
	for name, p := range spec.Programs {
		if p.SectionName != "iter/task_file" {
			t.Errorf("program %s sits in section %q, want iter/task_file", name, p.SectionName)
		}
		if p.Type != ebpf.Tracing || p.AttachType != ebpf.AttachTraceIter || p.AttachTo != "task_file" {
			t.Errorf("program %s: type %s, attach type %s, attach to %q; want tracing, trace iter, task_file",
				name, p.Type, p.AttachType, p.AttachTo)
		}
	}
}

// Read-only by construction. No instruction of the program loads from a map, which is how any
// read or write of a map (a lookup, an update, even a global's value) begins, so the program
// can touch none. The one map-like entry of the spec is the globals section that stores the
// type anchor unused_owner (the rule that keeps struct owner in the object's BTF, as in the
// other two objects): nothing else is declared, and nothing is pinned.
func TestOwnersTouchesNoMap(t *testing.T) {
	spec := loadOwners(t)
	anchors := map[string]bool{} // data sections that store a declared global variable
	for _, v := range spec.Variables {
		anchors[v.SectionName] = true
	}
	for name, m := range spec.Maps {
		if !anchors[name] || m.Pinning != ebpf.PinNone {
			t.Errorf("map %q (type %s, pinning %s): the owner iterator declares no map but its globals and pins nothing",
				name, m.Type, m.Pinning)
		}
	}
	for name, p := range spec.Programs {
		for i := range p.Instructions {
			if p.Instructions[i].IsLoadFromMap() {
				t.Errorf("program %s, instruction %d: loads from a map", name, i)
			}
		}
	}
}
