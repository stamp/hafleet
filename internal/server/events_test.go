package server

import (
	"strings"
	"testing"
	"time"

	"github.com/stamp/hafleet/internal/report"
	"github.com/stamp/hafleet/internal/server/store"
)

func TestReportEvents(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	last := now.Add(-30 * time.Hour)
	prev := &report.Report{Components: []report.Component{
		{Type: report.ComponentHACore, Name: "core", Installed: "2026.10.2"},
		{Type: "ha-app", Name: "ssh", Installed: "24.1.7", Extra: map[string]string{"title": "Advanced SSH"}},
	}}
	cur := &report.Report{
		Components: []report.Component{
			{Type: report.ComponentHACore, Name: "core", Installed: "2026.11.3"},
			{Type: "ha-app", Name: "ssh", Installed: "24.1.7", Extra: map[string]string{"title": "Advanced SSH"}},
			{Type: "ha-app", Name: "new", Installed: "1.0"},
		},
		Backups:         []report.Backup{{Type: "ha-backup", Name: "Automatic backup", LastSuccess: &last, SizeBytes: 22e6}},
		BackupLocations: []report.BackupLocation{{ID: "r2", Name: "R2", Latest: &last, LatestBytes: 22e6}},
	}
	ev := reportEvents("h1", prev, cur, now)
	if len(ev) != 3 {
		t.Fatalf("events = %+v", ev)
	}
	if ev[0].Kind != store.EventUpdate || ev[0].Key != "ha-core:core" || !strings.Contains(ev[0].Detail, `"from":"2026.10.2"`) || !ev[0].At.Equal(now) {
		t.Errorf("update = %+v", ev[0])
	}
	if ev[1].Kind != store.EventBackup || !ev[1].At.Equal(last) || !strings.Contains(ev[1].Detail, `"size":22000000`) {
		t.Errorf("backup = %+v", ev[1])
	}
	if ev[2].Key != "location:r2" {
		t.Errorf("location = %+v", ev[2])
	}
	if got := reportEvents("h1", nil, cur, now); len(got) != 2 {
		t.Errorf("first report events = %+v", got)
	}
}
