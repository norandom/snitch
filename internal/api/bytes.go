package api

import (
	"slices"
	"time"

	"github.com/norandom/snitch/internal/contract"
)

// missedLookups is how many owner lookups parked bytes survive: the second lookup that does
// not find the cookie books them to the unresolved entry.
const missedLookups = 2

// unresolvedKey is the row of bytes no owner was ever bound to: the wire's "unknown" program
// with no path and no address, marked so a client labels it unidentified (Req 5.3).
var unresolvedKey = Key{Program: UnknownProgram, Origin: OriginUnresolved}

// binding is a cookie's entry and the time bytes last arrived on it.
type binding struct {
	key  Key
	last time.Time
}

// parked are bytes for a cookie no event has claimed yet (design "Cookies"). lookups counts
// the owner lookups that did not find the cookie.
type parked struct {
	bytes   uint64
	at      time.Time
	lookups int
}

// AddBytes attributes a non-negative byte delta observed at the given time to the entry the
// cookie belongs to; an unclaimed cookie parks them (Req 3.2, 3.4).
func (t *Table) AddBytes(cookie, delta uint64, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	b, ok := t.cookies[cookie]
	if !ok {
		t.park(cookie, delta, at)
		return
	}
	en, present := t.m[b.key]
	contract.Invariant(present, "cookie maps to a present entry")
	if at.After(b.last) {
		t.cookies[cookie] = binding{key: b.key, last: at}
	}
	t.addBytes(en, delta, at)
}

func (t *Table) addBytes(en *entry, delta uint64, at time.Time) {
	if delta == 0 {
		return
	}
	en.bytes += delta
	en.buckets.add(at, delta, 0, 0)
	en.dirty = true
	t.touch(en, at)
}

func (t *Table) park(cookie, delta uint64, at time.Time) {
	if delta == 0 {
		return
	}
	p := t.pending[cookie]
	if p == nil {
		p = &parked{}
		t.pending[cookie] = p
	}
	p.bytes += delta
	p.at = at
}

// bind maps a cookie to its entry (a reused socket follows its latest destination) and drains
// bytes parked for it.
func (t *Table) bind(cookie uint64, en *entry, now time.Time) {
	if old, ok := t.cookies[cookie]; ok {
		if old.key == en.key {
			t.cookies[cookie] = binding{key: en.key, last: now}
			return
		}
		t.unbind(cookie, old.key)
	}
	t.cookies[cookie] = binding{key: en.key, last: now}
	en.cookies = append(en.cookies, cookie)
	if p, ok := t.pending[cookie]; ok {
		delete(t.pending, cookie)
		t.addBytes(en, p.bytes, p.at)
	}
}

func (t *Table) unbind(cookie uint64, k Key) {
	if old := t.m[k]; old != nil {
		old.cookies = slices.DeleteFunc(old.cookies, func(c uint64) bool { return c == cookie })
	}
}

// BindOwner books a parked cookie's bytes to its owner's row and binds the cookie to it, so
// the bytes that follow go there too (Req 5.3). The daemon names the owner as an event does:
// a configured program by its name, a program outside the rules file as program "unknown" with
// its path (never an empty program, never "unknown" without the path: the wire keeps that name
// for older clients, and a row nobody can name is not bound). The daemon also tells inbound
// from earlier. The row has no destination because no event ever named one. The cookie leaves
// the parked set. It reports false, changing nothing, when the cookie is not parked: never
// seen, claimed by an event, bound already, or booked as unresolved by LookupPass. A cookie
// whose owner cannot be named is left alone: it stays parked and ages to unresolved.
func (t *Table) BindOwner(cookie uint64, program, path, exe, origin string, now time.Time) bool {
	contract.Require(isOwnerOrigin(origin), "BindOwner: an owner is bound as inbound or earlier")
	contract.Require(program != "" && (program != UnknownProgram || path != ""),
		"BindOwner: an owner is named by its program, and by its path when the program is unknown")
	contract.Require(exeKeyed(program, exe), "BindOwner: only a program outside the rules file is keyed by its executable")
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.pending[cookie]; !ok {
		return false
	}
	t.bind(cookie, t.entryFor(Key{Program: program, Path: path, Origin: origin, Exe: exe}, now), now)
	return true
}

// LookupPass counts one owner lookup for every parked cookie and books each one the second
// lookup did not find to the unresolved entry; it returns how many were booked, the daemon's
// owner-miss count. The daemon calls it once per run of the socket-owner iterator, after that
// run's BindOwner calls: a cookie the run found is no longer parked and is not counted here.
// Nothing else ages parked bytes, Prune included: a daemon that never makes a pass keeps them
// parked until an event claims their cookie. The daemon therefore passes whenever cookies are
// parked, and a lookup it could not run (the iterator unavailable) counts as one that found
// nothing.
func (t *Table) LookupPass(now time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.agePending(now)
}

// Parked is how many cookies have bytes parked. The daemon asks before it walks the kernel's
// socket owners, so a host where nothing is parked never runs the iterator.
func (t *Table) Parked() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.pending)
}

// agePending books the bytes of every cookie missedLookups did not find to the unresolved
// row, at the time they arrived; it returns how many cookies it booked (lock held).
func (t *Table) agePending(now time.Time) (booked int) {
	for c, p := range t.pending {
		p.lookups++
		if p.lookups < missedLookups {
			continue
		}
		delete(t.pending, c)
		t.addBytes(t.entryFor(unresolvedKey, now), p.bytes, p.at)
		booked++
	}
	return booked
}

func (t *Table) entryFor(k Key, now time.Time) *entry {
	if en := t.m[k]; en != nil {
		return en
	}
	return t.insert(k, now)
}

// expireCookies drops cookies without bytes for CookieIdle from the index and from their
// entries' lists, in one pass over each; the entries and their totals stay (lock held).
func (t *Table) expireCookies(now time.Time) {
	touched := map[Key]struct{}{}
	for c, b := range t.cookies {
		if now.Sub(b.last) >= CookieIdle {
			delete(t.cookies, c)
			touched[b.key] = struct{}{}
		}
	}
	for k := range touched {
		if en := t.m[k]; en != nil {
			en.cookies = slices.DeleteFunc(en.cookies, func(c uint64) bool { _, live := t.cookies[c]; return !live })
		}
	}
}
