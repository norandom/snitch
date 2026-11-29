package main

import (
	"fmt"
	"sync"
	"testing"

	"github.com/norandom/snitch/internal/contract"
	"github.com/norandom/snitch/internal/contract/contracttest"
	"github.com/norandom/snitch/internal/rules"
)

// pathcache_test.go: the path cache by executable identity (desktop-split 2.4, Req 5.1): a
// remembered path comes back by its identity, the cache is bounded, and the pump and the owner
// job may use it at once.

func pathKey(ino uint64, dev uint32) rules.ExeKey { return rules.ExeKey{Ino: ino, Dev: dev} }

// A remembered path comes back by its identity, the same inode on another device being another
// executable. A zero identity (no executable: a kernel thread) and an empty path are nothing to
// remember. The path is kept as it was reported, a " (deleted)" suffix included.
func TestPathCacheRemembersAPathByExecutableIdentity(t *testing.T) {
	c := newPathCache(4)
	c.Put(pathKey(7, 1), "/usr/bin/curl")
	if got := c.Get(pathKey(7, 1)); got != "/usr/bin/curl" {
		t.Fatalf("got %q, want the remembered path", got)
	}
	if got := c.Get(pathKey(7, 2)); got != "" {
		t.Fatalf("the same inode on another device is another executable, got %q", got)
	}
	c.Put(rules.ExeKey{}, "/usr/bin/curl")
	c.Put(pathKey(8, 1), "")
	if c.Len() != 1 {
		t.Fatalf("a zero identity and an empty path are not remembered: %d entries", c.Len())
	}
	c.Put(pathKey(7, 1), "/opt/curl (deleted)")
	if got := c.Get(pathKey(7, 1)); got != "/opt/curl (deleted)" || c.Len() != 1 {
		t.Fatalf("the path reported last wins and the entry stays one: %q, %d entries", got, c.Len())
	}
}

// The cache is bounded: at the cap the entry learned first leaves and a later one stays; an
// identity learned again keeps its place in the order; an evicted identity comes back when a
// path is known for it once more. The daemon's cache holds its own cap and no more.
func TestPathCacheIsBoundedAndEvictsTheOldest(t *testing.T) {
	c := newPathCache(3)
	for i := uint64(1); i <= 3; i++ {
		c.Put(pathKey(i, 1), "/bin/p") // the order is 1, 2, 3
	}
	c.Put(pathKey(2, 1), "/bin/p2") // known again: its path changes, its place does not
	c.Put(pathKey(4, 1), "/bin/p")
	entries(t, c, map[uint64]string{2: "/bin/p2", 3: "/bin/p", 4: "/bin/p"}) // 1, learned first, left
	// the order is now 2, 3, 4: the next put makes 2 leave, learned again or not
	c.Put(pathKey(5, 1), "/bin/p")
	entries(t, c, map[uint64]string{3: "/bin/p", 4: "/bin/p", 5: "/bin/p"})
	c.Put(pathKey(1, 1), "/bin/p") // back, at the end of the order
	entries(t, c, map[uint64]string{1: "/bin/p", 4: "/bin/p", 5: "/bin/p"})
	d := newPathCache(pathCacheLimit)
	for i := uint64(0); i <= pathCacheLimit; i++ {
		d.Put(pathKey(i, 1), "/bin/p")
	}
	equal(t, "entries at the daemon's cap", d.Len(), pathCacheLimit)
	equal(t, "the executable learned first", d.Get(pathKey(0, 1)), "")
	equal(t, "the executable learned last", d.Get(pathKey(pathCacheLimit, 1)), "/bin/p")
}

// entries fails unless the cache holds exactly the given inodes, all on device 1, with their
// paths and no other one.
func entries(t *testing.T, c *pathCache, want map[uint64]string) {
	t.Helper()
	equal(t, "entries", c.Len(), len(want))
	for ino := uint64(0); ino < 10; ino++ {
		equal(t, fmt.Sprintf("inode %d", ino), c.Get(pathKey(ino, 1)), want[ino])
	}
}

// A cache nobody built knows nothing and remembers nothing: a lookup built without one needs
// no check of its own.
func TestNilPathCacheKnowsNothing(t *testing.T) {
	var c *pathCache
	c.Put(pathKey(1, 1), "/bin/p")
	if c.Get(pathKey(1, 1)) != "" || c.Len() != 0 {
		t.Fatal("a nil cache must stay empty")
	}
}

func TestPathCacheContracts(t *testing.T) {
	contracttest.Panics(t, contract.Precondition, func() { newPathCache(0) })
	// a cache above its cap cannot be built through the constructor; by hand, the next put
	// of a known identity breaks the postcondition
	over := &pathCache{limit: 1, paths: map[rules.ExeKey]string{pathKey(1, 1): "/a", pathKey(2, 1): "/b"},
		first: []rules.ExeKey{pathKey(1, 1), pathKey(2, 1)}}
	contracttest.Panics(t, contract.Postcondition, func() { over.Put(pathKey(1, 1), "/c") })
}

// The pump and the owner job share the cache. Puts from the owner job's side while the pump
// gets, under the race detector: every get is a path the cache was given for that identity or
// nothing, and the cache never grows past its cap.
func TestPathCacheIsSafeForThePumpAndTheOwnerJob(t *testing.T) {
	c := newPathCache(pathCacheLimit)
	const devices = 8
	var writers sync.WaitGroup
	for w := uint32(1); w <= devices; w++ {
		writers.Add(1)
		go func(dev uint32) {
			defer writers.Done()
			for i := uint64(1); i <= 4000; i++ {
				c.Put(pathKey(i, dev), fmt.Sprintf("/proc/%d/exe", i))
			}
		}(w)
	}
	var reader sync.WaitGroup
	reader.Add(1)
	go func() {
		defer reader.Done()
		for i := 0; i < 20000; i++ {
			ino := uint64(i%4000) + 1
			for dev := uint32(1); dev <= devices; dev++ {
				if p := c.Get(pathKey(ino, dev)); p != "" && p != fmt.Sprintf("/proc/%d/exe", ino) {
					t.Errorf("identity (%d, %d): got %q", ino, dev, p)
					return
				}
			}
			if n := c.Len(); n > pathCacheLimit {
				t.Errorf("%d entries, above the cap", n)
				return
			}
		}
	}()
	writers.Wait()
	reader.Wait()
	if c.Len() != pathCacheLimit {
		t.Fatalf("4000 executables on %d devices fill the cache: %d entries", devices, c.Len())
	}
}
