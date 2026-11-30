package status

import (
	"strings"
	"testing"
	"time"

	"github.com/stamp/hafleet/internal/report"
)

var now = time.Date(2026, 11, 29, 21, 0, 0, 0, time.UTC)

func ago(d time.Duration) *time.Time { t := now.Add(-d); return &t }

func keys(h Host, min Level) map[string]Level {
	out := map[string]Level{}
	for _, c := range h.Checks {
		if c.Level >= min {
			out[c.Key] = c.Level
		}
	}
	return out
}

func healthyLinux() *report.Report {
	free := 60.0
	return &report.Report{
		Host: report.Host{OS: "Ubuntu 24.04.3 LTS", OSID: "ubuntu", OSVersion: "24.04"},
		Components: []report.Component{
			{Type: report.ComponentOSPackageSet, Name: "apt", Extra: map[string]string{"lists_updated": now.Add(-6 * time.Hour).Format(time.RFC3339)}},
			{Type: report.ComponentContainer, Name: "homeassistant", Extra: map[string]string{"state": "running", "starts_on_boot": "true"}},
		},
		UpdatePolicy:   &report.UpdatePolicy{Installed: true, UnattendedUpgrades: true, TimersEnabled: true, LastResult: "ok"},
		RebootRequired: &report.RebootRequired{},
		Backups: []report.Backup{
			{Type: "ha-backup", LastSuccess: ago(3 * time.Hour)},
			{Type: "restic", Name: "volymer", Offsite: true, LastSuccess: ago(20 * time.Hour)},
		},
		Health: report.Health{DiskFreePct: &free},
	}
}

func TestHealthyHost(t *testing.T) {
	h := Evaluate(healthyLinux(), now.Add(-5*time.Minute), now)
	if p := h.Problems(); len(p) != 0 {
		t.Fatalf("healthy host has problems: %+v", p)
	}
	if h.Updates != "up to date" || h.Backup != "3h ago" || h.Worst("") != OK {
		t.Fatalf("summary = %q / %q", h.Updates, h.Backup)
	}
}

func TestProblems(t *testing.T) {
	r := healthyLinux()
	r.Components[0].Pending, r.Components[0].PendingSecurity, r.Components[0].Details = 12, 2, []string{"openssl", "libssl3"}
	r.Components[0].Extra["lists_updated"] = now.Add(-5 * 24 * time.Hour).Format(time.RFC3339)
	r.Components[1].Extra["starts_on_boot"] = "false"
	r.Components = append(r.Components, report.Component{Type: report.ComponentHACore, Name: "core", Installed: "2026.11.2", Latest: "2026.11.3", UpdateAvailable: true})
	r.UpdatePolicy.AutoReboot, r.UpdatePolicy.AutoRebootTime = true, "02:00"
	r.RebootRequired = &report.RebootRequired{Required: true, Since: ago(10 * 24 * time.Hour), Packages: []string{"linux-base"}}
	r.Backups[0].LastSuccess = ago(30 * time.Hour)
	r.Backups[1].LastSuccess = ago(8 * 24 * time.Hour)
	free := 4.0
	r.Health.DiskFreePct = &free
	r.Errors = []report.CollectorError{{Collector: "containers", Message: "boom"}}

	h := Evaluate(r, now.Add(-time.Hour), now)
	got := keys(h, Info)
	want := map[string]Level{
		"offline":              Warn,
		"apt-lists-old":        Warn,
		"security-updates":     Warn,
		"updates":              Info,
		"ha-updates":           Info,
		"reboot-restart":       Warn,
		"reboot-required":      Info, // automatic reboot is on
		"backup-old:ha-backup": Crit,
		"backup-old:volymer":   Crit,
		"no-offsite":           Warn,
		"disk":                 Crit,
		"collector:containers": Info,
	}
	for k, lvl := range want {
		if got[k] != lvl {
			t.Errorf("%s: level %v, want %v", k, got[k], lvl)
		}
	}
	if h.Updates != "2 security, 12 packages, 1 HA" {
		t.Errorf("updates summary %q", h.Updates)
	}
	if h.Worst(AreaBackup) != Crit || h.Problems()[0].Level != Crit {
		t.Error("worst level")
	}
}

func TestPolicyAndReboot(t *testing.T) {
	r := healthyLinux()
	r.UpdatePolicy.UnattendedUpgrades = false
	r.RebootRequired = &report.RebootRequired{Required: true, Since: ago(8 * 24 * time.Hour)}
	got := keys(Evaluate(r, now, now), Warn)
	if got["auto-updates"] != Warn || got["reboot-required"] != Warn {
		t.Fatalf("checks = %v", got)
	}
}

func TestOfflineAndEOL(t *testing.T) {
	r := healthyLinux()
	r.Host.OSVersion, r.Host.OS = "20.04", "Ubuntu 20.04.6 LTS"
	h := Evaluate(r, now.Add(-3*time.Hour), now)
	got := keys(h, Warn)
	if got["offline"] != Crit || got["os-eol"] != Crit {
		t.Fatalf("checks = %v", got)
	}
	if h := Evaluate(nil, time.Time{}, now); h.Worst(AreaOnline) != Warn {
		t.Fatal("never reported host should warn")
	}
	empty := Evaluate(&report.Report{}, now, now)
	if empty.Updates != "no data" || empty.Top(AreaBackup) != "No backup reported" || empty.Top(AreaHealth) != "" {
		t.Fatalf("empty report: %q %q %q", empty.Updates, empty.Top(AreaBackup), empty.Top(AreaHealth))
	}
}

func TestNoBackups(t *testing.T) {
	r := healthyLinux()
	r.Backups = nil
	h := Evaluate(r, now, now)
	if keys(h, Warn)["no-backup"] != Warn || h.Backup != "none" {
		t.Fatalf("no backups: %+v", h)
	}
}

func TestAge(t *testing.T) {
	for d, want := range map[time.Duration]string{30 * time.Second: "now", 5 * time.Minute: "5m", 3 * time.Hour: "3h", 72 * time.Hour: "3d"} {
		if got := Age(d); got != want {
			t.Errorf("Age(%v) = %q, want %q", d, got, want)
		}
	}
	if !strings.Contains(Evaluate(healthyLinux(), now, now).Checks[0].Detail, "now") {
		t.Error("online detail")
	}
}
