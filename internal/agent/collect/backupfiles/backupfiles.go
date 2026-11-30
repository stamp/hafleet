// Package backupfiles reads backup status files that backup scripts write
// on the host, so any tool (restic, borg, rsync, own scripts) can report.
//
// Each file in Dir is one backup job:
//
//   - name.json: {"name": "...", "last_success": "RFC 3339", "offsite": true, ...}
//   - any other file: its modification time is the last success, and its
//     name without extension is the job name. "touch /var/lib/hafleet/
//     backup.d/nas-rsync.ok" at the end of a script is enough.
package backupfiles

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/stamp/hafleet/internal/agent/hostfs"
	"github.com/stamp/hafleet/internal/report"
)

// DefaultDir is the default status directory on the host.
const DefaultDir = "/var/lib/hafleet/backup.d"

// Collector implements collect.Collector.
type Collector struct {
	FS  hostfs.FS
	Dir string
}

func (Collector) Name() string { return "backupfiles" }

type statusFile struct {
	Name          string     `json:"name"`
	Type          string     `json:"type"`
	Location      string     `json:"location"`
	Offsite       bool       `json:"offsite"`
	LastSuccess   *time.Time `json:"last_success"`
	LastAttempt   *time.Time `json:"last_attempt"`
	LastAttemptOK *bool      `json:"last_attempt_ok"`
	SizeBytes     uint64     `json:"size_bytes"`
}

func (c Collector) Collect(_ context.Context, r *report.Report) error {
	dir := c.Dir
	if dir == "" {
		dir = DefaultDir
	}
	entries, err := c.FS.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		p := path.Join(dir, e.Name())
		base := strings.TrimSuffix(e.Name(), path.Ext(e.Name()))
		if !strings.HasSuffix(e.Name(), ".json") {
			info, err := c.FS.Stat(p)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			t := info.ModTime().UTC()
			r.Backups = append(r.Backups, report.Backup{Type: "statusfile", Name: base, LastSuccess: &t})
			continue
		}
		b, err := c.FS.ReadFile(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var sf statusFile
		if err := json.Unmarshal(b, &sf); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", e.Name(), err))
			continue
		}
		if sf.Name == "" {
			sf.Name = base
		}
		if sf.Type == "" {
			sf.Type = "statusfile"
		}
		r.Backups = append(r.Backups, report.Backup{
			Type: sf.Type, Name: sf.Name, Location: sf.Location, Offsite: sf.Offsite,
			LastSuccess: utc(sf.LastSuccess), LastAttempt: utc(sf.LastAttempt), LastAttemptOK: sf.LastAttemptOK,
			SizeBytes: sf.SizeBytes,
		})
	}
	return errors.Join(errs...)
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}
