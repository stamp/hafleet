package status

import (
	"encoding/json"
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
		"collector:containers": Warn,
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

func TestThresholdsMerge(t *testing.T) {
	th, err := Merge([]byte(`{"offline_crit":"6h","disk_warn_pct":20,"ha_backup_max_age":"2d"}`))
	if err != nil {
		t.Fatal(err)
	}
	if th.OfflineCrit.D() != 6*time.Hour || th.DiskWarnPct != 20 || th.HABackupMaxAge.D() != 48*time.Hour || th.OfflineWarn != Defaults.OfflineWarn {
		t.Fatalf("merged = %+v", th)
	}
	if _, err := Merge([]byte(`{"offline_crit":"soon"}`)); err == nil {
		t.Fatal("bad duration accepted")
	}
	if _, err := Merge([]byte(`{"no_such_field":1}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	b, _ := json.Marshal(Defaults)
	if !strings.Contains(string(b), `"offsite_max_age":"7d"`) || !strings.Contains(string(b), `"offline_warn":"45m0s"`) {
		t.Fatalf("marshal = %s", b)
	}
	// Site thresholds change the outcome.
	r := healthyLinux()
	h := EvaluateWith(r, now.Add(-3*time.Hour), now, Context{Thresholds: &th})
	if keys(h, Warn)["offline"] != Warn {
		t.Fatalf("with 6h crit, 3h silence should be a warning: %v", keys(h, Info))
	}
}

func TestHAReleasesAndImages(t *testing.T) {
	r := healthyLinux()
	r.Components = append(r.Components,
		report.Component{Type: report.ComponentHACore, Name: "core", Installed: "2026.7.3"},
		report.Component{Type: report.ComponentContainer, Name: "z2m", Image: "koenkk/zigbee2mqtt:2", Digest: "sha256:old", Extra: map[string]string{"state": "running", "starts_on_boot": "true"}},
	)
	ctx := Context{Releases: Releases{Core: "2026.11.3"}, RemoteDigests: map[string]string{"koenkk/zigbee2mqtt:2": "sha256:new"}}
	h := EvaluateWith(r, now, now, ctx)
	got := keys(h, Info)
	if got["ha-core-behind"] != Warn || got["ha-updates"] != Info || got["image-updates"] != Info {
		t.Fatalf("checks = %v", got)
	}
	if !strings.Contains(h.Updates, "1 HA") {
		t.Fatalf("summary = %q", h.Updates)
	}
}

func TestVersionHelpers(t *testing.T) {
	if MonthsBehind("2026.9.1", "2026.11.0") != 2 || MonthsBehind("2025.12.4", "2026.2.0") != 2 || MonthsBehind("x", "2026.1.0") != -1 || MonthsBehind("2026.12.0", "2026.11.0") != 0 {
		t.Fatal("MonthsBehind")
	}
	cases := []struct {
		a, b string
		want int
	}{{"2026.9.1", "2026.10.0", -1}, {"2026.11.3", "2026.11.3", 0}, {"2026.12.0b1", "2026.12.0", -1}, {"16.3", "16.10", -1}}
	for _, c := range cases {
		if got := CompareDotted(c.a, c.b); got != c.want {
			t.Errorf("CompareDotted(%q,%q)=%d", c.a, c.b, got)
		}
	}
}

func TestShortList(t *testing.T) {
	if got := shortList([]string{"a", "b", "c"}, 2); got != "a, b and 1 more" {
		t.Fatalf("shortList = %q", got)
	}
	if got := shortList([]string{"a"}, 2); got != "a" {
		t.Fatalf("shortList = %q", got)
	}
}

func TestInRange(t *testing.T) {
	cases := []struct {
		v, r string
		want bool
	}{
		{"2024.1.5", "< 2024.1.6", true},
		{"2024.1.6", "< 2024.1.6", false},
		{"2023.12.0", ">= 2024.1.0, < 2024.1.6", false},
		{"2024.1.0", ">= 2024.1.0, < 2024.1.6", true},
		{"2024.2.1", "<= 2024.2.1", true},
		{"1.0", "= 1.0", true},
		{"1.0", "", false},
	}
	for _, c := range cases {
		if got := InRange(c.v, c.r); got != c.want {
			t.Errorf("InRange(%q, %q) = %v", c.v, c.r, got)
		}
	}
}

func TestSecurityChecks(t *testing.T) {
	r := healthyLinux()
	r.Components = append(r.Components,
		report.Component{Type: report.ComponentHACore, Name: "core", Installed: "2026.2.1"},
		report.Component{Type: report.ComponentHASupervisor, Name: "supervisor", Installed: "2026.11.1"})
	ctx := Context{
		Advisories: map[string][]Advisory{
			"core": {
				{ID: "GHSA-1", CVE: "CVE-2026-1", Summary: "XSS", Severity: "high", Ranges: []string{"< 2026.3.2"}, Patched: []string{"2026.3.2"}},
				{ID: "GHSA-2", Summary: "Old bug", Severity: "medium", Ranges: []string{"< 2025.1.0"}},
			},
			"supervisor": {{ID: "GHSA-3", Summary: "Info leak", Severity: "medium", Ranges: []string{"< 2026.12.0"}}},
		},
		Vulns: []Vuln{
			{ID: "CVE-2026-9", Severity: "CRITICAL", CVSS: 9.8, Component: "openssl", Version: "3.0.13", Where: "host"},
			{ID: "CVE-2026-8", Severity: "HIGH", CVSS: 7.5, Component: "zlib", Version: "1.3", Where: "eclipse-mosquitto:2"},
			{ID: "CVE-2026-7", Severity: "MEDIUM", CVSS: 5.0, Component: "x", Version: "1"},
		},
	}
	h := EvaluateWith(r, now, now, ctx)
	got := keys(h, Info)
	if got["ha-advisory:core"] != Crit || got["ha-advisory:supervisor"] != Warn || got["vulns-critical"] != Crit || got["vulns-high"] != Warn {
		t.Fatalf("checks = %v", got)
	}
	for _, c := range h.Checks {
		if c.Key == "ha-advisory:core" && (!strings.Contains(c.Detail, "GHSA-1 (CVE-2026-1) high: XSS, fixed in 2026.3.2") || strings.Contains(c.Detail, "GHSA-2")) {
			t.Fatalf("detail = %q", c.Detail)
		}
		if c.Key == "vulns-critical" && c.Title != "1 critical vulnerability" {
			t.Fatalf("title = %q", c.Title)
		}
	}
}

func TestScheduleInterval(t *testing.T) {
	for _, tc := range []struct {
		s    *report.BackupSchedule
		want time.Duration
	}{
		{nil, 0},
		{&report.BackupSchedule{Recurrence: "never"}, 0},
		{&report.BackupSchedule{Recurrence: "daily"}, 24 * time.Hour},
		{&report.BackupSchedule{Recurrence: "custom_days", Days: []string{"sun"}}, 7 * 24 * time.Hour},
		{&report.BackupSchedule{Recurrence: "custom_days", Days: []string{"mon", "thu"}}, 4 * 24 * time.Hour},
		{&report.BackupSchedule{Recurrence: "custom_days", Days: []string{"sat", "sun", "mon"}}, 5 * 24 * time.Hour},
		{&report.BackupSchedule{Recurrence: "custom_days"}, 0},
	} {
		if got := ScheduleInterval(tc.s); got != tc.want {
			t.Errorf("%+v: %s, want %s", tc.s, got, tc.want)
		}
	}
}

func TestWeeklyHABackupSchedule(t *testing.T) {
	now := time.Date(2026, 11, 30, 14, 0, 0, 0, time.UTC)
	last := time.Date(2026, 11, 29, 3, 43, 0, 0, time.UTC)
	ok := true
	r := &report.Report{
		Backups: []report.Backup{{Type: "ha-backup", Name: "Automatic backup", Offsite: true, LastSuccess: &last,
			LastAttemptOK: &ok, Schedule: &report.BackupSchedule{Recurrence: "custom_days", Days: []string{"sun"}}}},
		Health: report.Health{Issues: []string{"issue: no_current_backup/system", "repair (HACS): restart required, Scheduler component"}},
	}
	levels := func(r *report.Report, now time.Time) map[string]Level {
		out := map[string]Level{}
		for _, c := range Evaluate(r, now, now).Checks {
			out[c.Key] = c.Level
		}
		return out
	}
	got := levels(r, now)
	if _, bad := got["backup-old:Automatic backup"]; bad {
		t.Errorf("weekly backup one day old flagged: %v", got)
	}
	if _, bad := got["no-offsite"]; bad {
		t.Errorf("offsite flagged: %v", got)
	}
	if _, bad := got["issue:issue: no_current_backup/system"]; bad {
		t.Errorf("Supervisor no_current_backup not filtered: %v", got)
	}
	if got["issue:repair (HACS): restart required, Scheduler component"] != Warn {
		t.Errorf("repair missing: %v", got)
	}
	// Seven days and a bit: still within the grace; eight days: too old.
	if got := levels(r, last.Add(7*24*time.Hour+time.Hour)); got["backup-old:Automatic backup"] != 0 {
		t.Errorf("flagged within grace: %v", got)
	}
	if got := levels(r, last.Add(8*24*time.Hour)); got["backup-old:Automatic backup"] != Crit || got["no-offsite"] != Warn {
		t.Errorf("not flagged after 8 days: %v", got)
	}
	// Daily schedule keeps the 26 h limit.
	r.Backups[0].Schedule = &report.BackupSchedule{Recurrence: "daily"}
	if got := levels(r, now); got["backup-old:Automatic backup"] != Crit {
		t.Errorf("daily backup 34 h old not flagged: %v", got)
	}
}
