package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/stamp/hafleet/internal/report"
)

const securitySeenFile = "security-seen.json"

// markSecuritySince records when each pending security update was first
// seen and puts the oldest in the apt component as "security_since". The
// server uses it to wait for unattended-upgrades before it warns. The
// record lives in the state directory, so it survives restarts.
func (a *Agent) markSecuritySince(r *report.Report, now time.Time) {
	var comp *report.Component
	for i := range r.Components {
		if r.Components[i].Type == report.ComponentOSPackageSet {
			comp = &r.Components[i]
		}
	}
	if comp == nil {
		return
	}
	file := filepath.Join(a.cfg.StateDir, securitySeenFile)
	if a.securitySeen == nil {
		a.securitySeen = map[string]time.Time{}
		if b, err := os.ReadFile(file); err == nil {
			_ = json.Unmarshal(b, &a.securitySeen)
		}
	}
	seen := map[string]time.Time{}
	var oldest time.Time
	for _, name := range comp.Details {
		t, ok := a.securitySeen[name]
		if !ok || t.After(now) {
			t = now.UTC().Truncate(time.Second)
		}
		seen[name] = t
		if oldest.IsZero() || t.Before(oldest) {
			oldest = t
		}
	}
	changed := len(seen) != len(a.securitySeen)
	for k, v := range seen {
		if old, ok := a.securitySeen[k]; !ok || !old.Equal(v) {
			changed = true
		}
	}
	a.securitySeen = seen
	if !oldest.IsZero() {
		if comp.Extra == nil {
			comp.Extra = map[string]string{}
		}
		comp.Extra["security_since"] = oldest.Format(time.RFC3339)
	}
	if changed {
		b, _ := json.Marshal(seen)
		tmp := file + ".tmp"
		if err := os.WriteFile(tmp, b, 0o600); err == nil {
			err = os.Rename(tmp, file)
			if err != nil {
				a.log.Debug("save security-seen", "err", err)
			}
		}
	}
}
