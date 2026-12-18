package main

import (
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/norandom/snitch/internal/rules"
)

func (d *daemon) validateEdit(ov *rules.File, entries []temporaryEntry) error {
	base, err := rules.Load(d.cfg.rules)
	if errors.Is(err, os.ErrNotExist) {
		base, err = &rules.File{Name: d.cfg.rules}, nil
	}
	if err != nil {
		return err
	}
	permanent, err := rules.Merge(base, ov)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	_, err = mergeTemporary(permanent, entries, d.log)
	return err
}

// Overlap is defined by the exact expanded trie keys, including both
// transports for an any-protocol rule with a port.
func checkTemporary(permanent *rules.File, entries []temporaryEntry) error {
	seen := map[editKey]bool{}
	for _, e := range entries {
		keys := rules.Expand(&e.rule)
		for _, key := range keys {
			k := e.key
			k.proto = key.Proto
			if seen[k] {
				return errors.New("overlapping temporary rules")
			}
			seen[k] = true
		}
		if shadowsWiderDeny(permanent, e, keys) {
			return errors.New("temporary rule would remove a wider deny")
		}
	}
	return nil
}

func shadowsWiderDeny(f *rules.File, e temporaryEntry, keys []rules.ProtoPort) bool {
	for i := range f.Rules {
		r := &f.Rules[i]
		if r.Verdict != rules.Deny || r.Program != e.Program || r.Dest() != e.rule.Dest() {
			continue
		}
		common, extra := false, false
		for _, k := range rules.Expand(r) {
			if slices.Contains(keys, k) {
				common = true
			} else {
				extra = true
			}
		}
		if common && extra {
			return true
		}
	}
	return false
}

func mergeTemporary(permanent *rules.File, entries []temporaryEntry, notice func(string)) (*snapshot, error) {
	if err := checkTemporary(permanent, entries); err != nil {
		return nil, err
	}
	f, err := rules.MergeTemporary(permanent, &rules.File{}, temporaryFile(entries))
	if err != nil {
		return nil, err
	}
	res, err := rules.Resolve(f, rules.OSFS(notice))
	if err != nil {
		return nil, err
	}
	return &snapshot{res: res, ent: rules.Encode(res)}, nil
}

func (d *daemon) loadEffective(path, overlay string, notice func(string)) (*snapshot, error) {
	d.temp.mu.Lock()
	defer d.temp.mu.Unlock()
	permanent, err := loadRules(path, overlay, notice)
	if err != nil || len(d.temp.entries) == 0 || permanent.rulesErr != nil {
		return permanent, err
	}
	return d.withTemporary(permanent, notice), nil
}

func (d *daemon) fallbackTemporary(permanent *snapshot) *snapshot {
	d.temp.mu.Lock()
	defer d.temp.mu.Unlock()
	return d.withTemporary(permanent, d.log)
}

func (d *daemon) withTemporary(permanent *snapshot, notice func(string)) *snapshot {
	if len(d.temp.entries) == 0 {
		return permanent
	}
	snap, err := mergeTemporary(permanent.res.File, d.temp.entries, notice)
	if err != nil {
		notice(fmt.Sprintf("ignoring temporary rules: %v", err))
		return permanent
	}
	snap.permanent = permanent
	return snap
}
