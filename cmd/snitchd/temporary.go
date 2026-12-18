package main

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/jobs"
	"github.com/norandom/snitch/internal/rules"
)

type temporaryState struct {
	mu      sync.Mutex // serializes API edits of both sources, expiry and full loads
	entries []temporaryEntry
	dirty   bool
	clock   func() time.Time
}

func (s *temporaryState) index(key editKey) int {
	return slices.IndexFunc(s.entries, func(e temporaryEntry) bool { return e.key == key })
}

// Only an exact path already declared by this store can be reused by path
// after reload. A permanent edit cannot depend on a temporary declaration.
func (s *temporaryState) programName(req api.Request) string {
	if req.TTL != "" && req.Program == "" && req.Path != "" {
		for _, e := range s.entries {
			if e.Path == req.Path {
				return e.Program
			}
		}
	}
	return req.Program
}

// For a temporary add, edit a scratch list of declarations. Existing overlay
// programs keep their source, new ones belong only to the temporary store.
func (s *temporaryState) programs(ov *rules.File, temporary bool) *rules.File {
	if !temporary {
		return ov
	}
	f := temporaryFile(s.entries)
	f.Programs = append(f.Programs, ov.Programs...)
	return f
}

func temporaryFile(entries []temporaryEntry) *rules.File {
	f := &rules.File{Name: rules.SourceTemporary}
	seen := map[string]string{}
	for _, e := range entries {
		if e.Path != "" && seen[e.Program] != e.Path {
			seen[e.Program] = e.Path
			f.Programs = append(f.Programs, rules.Program{Name: e.Program, Paths: []string{e.Path}, Source: rules.SourceTemporary})
		}
		f.Rules = append(f.Rules, e.rule)
	}
	return f
}

func (d *daemon) addTemporary(ov, programs *rules.File, k editKey, req api.Request) (string, error) {
	ttl, err := api.ParseTTL(req.TTL)
	if err != nil {
		return "", err
	}
	now := d.temp.clock
	if now == nil {
		now = time.Now
	}
	rec := temporaryRecord{Program: k.program, To: req.To, Port: req.Port, Proto: req.Proto,
		Verdict: req.Verdict, Note: req.Note, Until: now().UTC().Add(ttl)}
	for _, p := range programs.Programs {
		if p.Name == k.program && !slices.ContainsFunc(ov.Programs, func(p rules.Program) bool { return p.Name == k.program }) {
			rec.Path = p.Paths[0]
		}
	}
	e, err := rec.parse()
	if err != nil {
		return "", err
	}
	entries := slices.Clone(d.temp.entries)
	action := "added"
	if i := d.temp.index(k); i >= 0 {
		entries[i] = e
		action = "replaced"
	} else {
		entries = append(entries, e)
	}
	if err := d.commitTemporary(ov, entries); err != nil {
		return "", err
	}
	return fmt.Sprintf("temporary rule %s: %s %s until %s (applies within 5 s)", action, k, req.Verdict, e.Until.Format(time.RFC3339Nano)), nil
}

func (d *daemon) removeTemporary(i int, k editKey) (string, error) {
	ov, err := d.loadOverlay()
	if err != nil {
		return "", err
	}
	if err := d.commitTemporary(ov, slices.Delete(slices.Clone(d.temp.entries), i, i+1)); err != nil {
		return "", err
	}
	return fmt.Sprintf("temporary rule removed: %s (applies within 5 s)", k), nil
}

func (d *daemon) commitTemporary(ov *rules.File, entries []temporaryEntry) error {
	if err := d.validateEdit(ov, entries); err != nil {
		return err
	}
	if err := d.saveTemporary(entries); err != nil {
		return err
	}
	d.temp.entries = entries
	d.temp.dirty = true
	return nil
}

// Lock order is reloader.mu then temp.mu. Release temp.mu before calling
// reload, and retry a failed apply even if there are no more records.
func (d *daemon) temporaryTick(r *reloader) jobs.Job {
	return func(context.Context) error {
		s := &d.temp
		s.mu.Lock()
		now := r.clock()
		n := len(s.entries)
		s.entries = slices.DeleteFunc(s.entries, func(e temporaryEntry) bool { return !e.live(now) })
		if n != len(s.entries) {
			d.rewriteTemporary()
			s.dirty = true
		}
		dirty := s.dirty
		s.dirty = false
		s.mu.Unlock()
		if dirty && !r.reload(true) {
			s.mu.Lock()
			s.dirty = true
			s.mu.Unlock()
		}
		return nil
	}
}
