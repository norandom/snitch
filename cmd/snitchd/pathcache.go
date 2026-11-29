// pathcache.go: the daemon's memory of executable paths by executable identity (desktop-split
// 5.1).
//
// What it does. The kernel puts the executable's inode and device on every event but writes its
// path only for some (the programs outside the rules file, or every program in learning mode);
// for the others the daemon reads /proc/<pid>/exe, which fails once the process is gone. The
// cache remembers a path by identity whenever one becomes known (the kernel's path on an event,
// a /proc read by the pump or by the owner job) and answers the events and the owner records
// whose process is gone. Task 3.2's trace names its ancestors from it as well.
//
// Fail-safe implications. The cache is memory the daemon keeps for itself, outside the decision
// path: nothing here touches BPF, the maps, a verdict or a mode. A miss is an empty path, and the
// event keeps its process name (the kernel's no_exe counter counts events without an
// executable). Nothing here can make the daemon exit, deny or change a mode.
package main

import (
	"sync"

	"github.com/norandom/snitch/internal/contract"
	"github.com/norandom/snitch/internal/rules"
)

// pathCacheLimit is the cap: the bound of the kernel's programs map (bpf/snitch.bpf.c), the
// order of magnitude of the distinct executables one host runs. Without a cap a host that keeps
// producing new executables (build output run once, a container image per run, a store path per
// package version) would grow the daemon's memory for as long as it runs; at the cap the entry
// learned first leaves. An executable still in use comes back by itself: its next event carries
// the kernel's path or finds the process alive. At the cap the cache is about half a mebibyte
// with ordinary paths and under one and a half with paths of the full 256 bytes.
const pathCacheLimit = 4096

// exePaths is the daemon's one cache, shared by the event pump and the owner job. A
// package-level seam: daemon.go is at its 300-line cap and gets no field (as loadOwners).
var exePaths = newPathCache(pathCacheLimit)

// pathCache maps an executable's identity, as the kernel reports it (rules.ExeKey: the inode
// and the device), to its path: at most limit entries. A path is stored as the kernel or /proc
// reported it, a " (deleted)" suffix included when that is what they report, so the wire and
// the learned file show the executable as the host names it.
//
// One mutex, like the learner's: the pump goroutine and the owner job put and get at once, each
// operation is a map access, and two puts at once cannot lose one another's entry (a copied map
// under compare-and-swap needs a retry loop for the same guarantee). The mutex is never held
// while /proc is read. A nil *pathCache knows nothing and remembers nothing, so a caller built
// without one needs no check.
type pathCache struct {
	mu    sync.Mutex
	limit int
	paths map[rules.ExeKey]string
	first []rules.ExeKey // the insertion order: first[0] is the entry learned first
}

// newPathCache builds an empty cache of limit entries.
func newPathCache(limit int) *pathCache {
	contract.Require(limit > 0, "newPathCache: the cache needs a cap")
	return &pathCache{limit: limit, paths: make(map[rules.ExeKey]string, limit)}
}

// Put remembers path for exe. A zero identity (no executable: a kernel thread) and an empty path
// are nothing to remember, so both are ignored. An identity already remembered keeps its place
// in the eviction order; its path is the one reported last.
func (c *pathCache) Put(exe rules.ExeKey, path string) {
	if c == nil || exe == (rules.ExeKey{}) || path == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, known := c.paths[exe]; !known {
		for len(c.first) >= c.limit {
			delete(c.paths, c.first[0])
			c.first = c.first[1:]
		}
		c.first = append(c.first, exe)
	}
	c.paths[exe] = path
	contract.Ensure(len(c.paths) == len(c.first) && len(c.paths) <= c.limit, "pathCache: never above its cap")
}

// Get is the path remembered for exe, "" when there is none.
func (c *pathCache) Get(exe rules.ExeKey) string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.paths[exe]
}

// Len is how many paths are remembered.
func (c *pathCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.paths)
}
