package status

import (
	"strings"
	"testing"
	"time"

	"github.com/stamp/hafleet/internal/report"
)

func TestSecurityWaitsForUnattendedUpgrades(t *testing.T) {
	now := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { t := now.Add(d); return &t }
	build := func(since time.Duration, p *report.UpdatePolicy) *report.Report {
		c := report.Component{Type: report.ComponentOSPackageSet, Name: "apt", Pending: 1, PendingSecurity: 1,
			Details: []string{"openssl"}, Extra: map[string]string{}}
		if since != 0 {
			c.Extra["security_since"] = now.Add(since).Format(time.RFC3339)
		}
		return &report.Report{Agent: report.Agent{Kind: report.KindLinux}, Host: report.Host{Hostname: "h"},
			CollectedAt: now, Components: []report.Component{c}, UpdatePolicy: p}
	}
	auto := func(mod func(p *report.UpdatePolicy)) *report.UpdatePolicy {
		p := &report.UpdatePolicy{Installed: true, UnattendedUpgrades: true, TimersEnabled: true,
			LastRun: at(-9 * time.Hour), LastResult: "ok", RandomDelaySeconds: 3600, NextRun: at(15 * time.Hour)}
		if mod != nil {
			mod(p)
		}
		return p
	}
	cases := []struct {
		name string
		r    *report.Report
		want Level
	}{
		{"appeared after the last run: waits", build(-2*time.Hour, auto(nil)), Info},
		{"a run since then did not install them", build(-2*time.Hour, auto(func(p *report.UpdatePolicy) { p.LastRun = at(-90 * time.Minute) })), Warn},
		{"run still in progress", build(-2*time.Hour, auto(func(p *report.UpdatePolicy) { p.LastTriggered = at(-10 * time.Minute) })), Info},
		{"no run for over a day", build(-27*time.Hour, auto(func(p *report.UpdatePolicy) { p.LastRun = at(-50 * time.Hour) })), Warn},
		{"automatic updates off", build(-2*time.Hour, auto(func(p *report.UpdatePolicy) { p.UnattendedUpgrades = false })), Warn},
		{"last run failed", build(-2*time.Hour, auto(func(p *report.UpdatePolicy) { p.LastResult = "error" })), Warn},
		{"old agent without since", build(0, auto(nil)), Warn},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := Evaluate(tc.r, now, now)
			for _, c := range h.Checks {
				if c.Key == "security-updates" {
					if c.Level != tc.want {
						t.Fatalf("level = %v, want %v (%s)", c.Level, tc.want, c.Detail)
					}
					if tc.want == Info && !strings.Contains(c.Detail, "next run Wed 2 Dec 06:00 + up to 1h") {
						t.Errorf("detail = %q", c.Detail)
					}
					return
				}
			}
			t.Fatal("no security-updates check")
		})
	}
}
