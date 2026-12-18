package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/norandom/snitch/internal/api"
	"github.com/norandom/snitch/internal/rules"
	"github.com/norandom/snitch/internal/trial"
)

// Each record carries its own path declaration, so the first rule for that path
// can expire without invalidating the others. Never persist request envelopes.
type temporaryRecord struct {
	Program string    `json:"program"`
	Path    string    `json:"path,omitempty"`
	To      string    `json:"to"`
	Port    int       `json:"port,omitempty"`
	Proto   string    `json:"proto,omitempty"`
	Verdict string    `json:"verdict"`
	Note    string    `json:"note,omitempty"`
	Until   time.Time `json:"until"`
}

type temporaryEntry struct {
	temporaryRecord
	key  editKey
	rule rules.Rule
}

func (rec temporaryRecord) parse() (temporaryEntry, error) {
	key, err := parseEditKey(api.Request{Program: rec.Program, To: rec.To, Proto: rec.Proto, Port: rec.Port})
	if err != nil {
		return temporaryEntry{}, err
	}
	v, err := editVerdict(rec.Verdict)
	if err != nil {
		return temporaryEntry{}, err
	}
	if rec.Program == "" || (rec.Path != "" && !filepath.IsAbs(rec.Path)) || (rec.Program == "any" && v == rules.Deny) {
		return temporaryEntry{}, errors.New("invalid temporary program")
	}
	if err := key.allowVerdict(rec.To, v); err != nil {
		return temporaryEntry{}, err
	}
	return temporaryEntry{temporaryRecord: rec, key: key, rule: rules.Rule{Program: key.program, To: key.to, Name: key.name, Proto: key.proto, Ports: key.ports(), Verdict: v, Note: rec.Note, Source: rules.SourceTemporary}}, nil
}

func (d *daemon) temporaryPath() string { return filepath.Join(d.cfg.stateDir, "temporary.json") }

func (d *daemon) saveTemporary(entries []temporaryEntry) error {
	records := make([]temporaryRecord, len(entries))
	for i, e := range entries {
		records[i] = e.temporaryRecord
	}
	data, err := json.Marshal(records)
	if err != nil {
		return err
	}
	return trial.OSStore(d.cfg.stateDir).FS.WriteFile(d.temporaryPath(), data)
}

func readTemporary(path string, uid uint32) ([]json.RawMessage, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != uid {
		return nil, errors.New("unsafe temporary file owner, type or mode")
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	var raw []json.RawMessage
	if err = json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, errors.New("expected a list of temporary rules")
	}
	return raw, nil
}

// The daemon passes uid 0. Unprivileged tests substitute their own uid.
func (d *daemon) restoreTemporary(now time.Time, uid uint32) {
	path := d.temporaryPath()
	d.temp.entries = nil
	raw, err := readTemporary(path, uid)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		aside := fmt.Sprintf("%s.corrupt-%d", path, now.Unix())
		if move := os.Rename(path, aside); move != nil {
			err = errors.Join(err, move)
		}
		d.log(fmt.Sprintf("ignoring %s: %v", path, err))
		return
	}
	for _, line := range raw {
		var rec temporaryRecord
		if json.Unmarshal(line, &rec) != nil || !rec.live(now) {
			continue
		}
		if e, err := rec.parse(); err == nil {
			d.temp.entries = append(d.temp.entries, e)
		}
	}
	if len(raw) != len(d.temp.entries) {
		d.rewriteTemporary()
	}
}

func (rec temporaryRecord) live(now time.Time) bool {
	return rec.Until.After(now) && !rec.Until.After(now.Add(api.TTLMax))
}

func (d *daemon) rewriteTemporary() {
	if err := d.saveTemporary(d.temp.entries); err != nil {
		d.log(fmt.Sprintf("temporary rules rewrite failed: %v", err))
	}
}
