package server

import (
	"context"
	"encoding/json"
	"time"

	"github.com/stamp/hafleet/internal/report"
	"github.com/stamp/hafleet/internal/server/store"
)

// componentLabel is how a component is named in events and the portal.
func componentLabel(c report.Component) string {
	if t := c.Extra["title"]; t != "" {
		return t
	}
	return c.Name
}

// reportEvents derives timeline events from a new report: version changes
// against the previous report, and every backup time the report knows
// (stored once per time, so re-sent times add nothing).
func reportEvents(hostID string, prev, cur *report.Report, now time.Time) []store.Event {
	var out []store.Event
	add := func(at time.Time, kind, key string, detail map[string]any) {
		b, _ := json.Marshal(detail)
		out = append(out, store.Event{HostID: hostID, At: at.UTC(), Kind: kind, Key: key, Detail: string(b)})
	}
	if prev != nil {
		before := map[string]string{}
		for _, c := range prev.Components {
			before[string(c.Type)+":"+c.Name] = c.Installed
		}
		for _, c := range cur.Components {
			key := string(c.Type) + ":" + c.Name
			if old := before[key]; old != "" && c.Installed != "" && old != c.Installed {
				add(now, store.EventUpdate, key, map[string]any{"name": componentLabel(c), "type": c.Type, "from": old, "to": c.Installed})
			}
		}
	}
	for _, b := range cur.Backups {
		if b.LastSuccess == nil {
			continue
		}
		name := b.Name
		if name == "" {
			name = b.Type
		}
		d := map[string]any{"name": name, "offsite": b.Offsite}
		if b.SizeBytes > 0 {
			d["size"] = b.SizeBytes
		}
		add(*b.LastSuccess, store.EventBackup, "backup:"+b.Type+":"+name, d)
	}
	for _, l := range cur.BackupLocations {
		if l.Latest == nil {
			continue
		}
		add(*l.Latest, store.EventBackup, "location:"+l.ID, map[string]any{"name": l.Name, "offsite": l.Offsite, "size": l.LatestBytes})
	}
	return out
}

func (s *Server) recordEvents(ctx context.Context, hostID string, prev, cur *report.Report) {
	if ev := reportEvents(hostID, prev, cur, s.now()); len(ev) > 0 {
		if err := s.store.AddEvents(ctx, ev); err != nil {
			s.log.Warn("record events", "host", hostID, "err", err)
		}
	}
}
