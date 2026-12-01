package apt

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/stamp/hafleet/internal/agent/hostfs"
	"github.com/stamp/hafleet/internal/report"
)

func TestParseTimespan(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"60m": time.Hour, "1h 30min": 90 * time.Minute, "3600": time.Hour, "12h": 12 * time.Hour, "0": 0,
	} {
		if got, ok := parseTimespan(in); !ok || got != want {
			t.Errorf("%q = %v, %v", in, got, ok)
		}
	}
	if _, ok := parseTimespan("soon"); ok {
		t.Error("accepted garbage")
	}
}

func TestCalendarNext(t *testing.T) {
	loc := time.FixedZone("CET", 3600)
	// Tuesday 2026-12-01 07:30.
	now := time.Date(2026, 12, 1, 7, 30, 0, 0, loc)
	cases := map[string]time.Time{
		"*-*-* 6:00":         time.Date(2026, 12, 2, 6, 0, 0, 0, loc),
		"*-*-* 6,18:00":      time.Date(2026, 12, 1, 18, 0, 0, 0, loc),
		"daily":              time.Date(2026, 12, 2, 0, 0, 0, 0, loc),
		"Mon..Fri 04:30":     time.Date(2026, 12, 2, 4, 30, 0, 0, loc),
		"Sat,Sun *-*-* 9:15": time.Date(2026, 12, 5, 9, 15, 0, 0, loc),
		"*-*-* *:0/20":       time.Date(2026, 12, 1, 7, 40, 0, 0, loc),
		"weekly":             time.Date(2026, 12, 7, 0, 0, 0, 0, loc),
	}
	for expr, want := range cases {
		cal, ok := parseCalendar(expr)
		if !ok {
			t.Errorf("%q: not parsed", expr)
			continue
		}
		if got, _ := cal.next(now); !got.Equal(want) {
			t.Errorf("%q: next = %v, want %v", expr, got, want)
		}
	}
	for _, bad := range []string{"2026-12-24 18:00", "*-*-* 25:00", "Funday 6:00", "*-*-* 6:00 Europe/Stockholm"} {
		if _, ok := parseCalendar(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
	if n, ok := nextRun([]string{"*-*-* 18:00", "*-*-* 6:00"}, now); !ok || n.Hour() != 18 {
		t.Errorf("nextRun = %v", n)
	}
}

func TestCollectTimer(t *testing.T) {
	root := ubuntuRoot(t)
	write(t, root, "/lib/systemd/system/apt-daily-upgrade.timer", `[Unit]
Description=Daily apt upgrade and clean activities

[Timer]
OnCalendar=*-*-* 6:00
RandomizedDelaySec=60m
Persistent=true
`)
	// An override replaces the schedule.
	write(t, root, "/etc/systemd/system/apt-daily-upgrade.timer.d/override.conf", `[Timer]
OnCalendar=
OnCalendar=Mon..Fri 03:30
RandomizedDelaySec=15m
`)
	write(t, root, "/var/lib/systemd/timers/stamp-apt-daily-upgrade.timer", "")
	stamp := time.Date(2026, 11, 30, 2, 41, 0, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(root, "var/lib/systemd/timers/stamp-apt-daily-upgrade.timer"), stamp, stamp); err != nil {
		t.Fatal(err)
	}

	var r report.Report
	now := func() time.Time { return time.Date(2026, 12, 1, 6, 30, 0, 0, time.UTC) } // Tuesday
	if err := (Collector{FS: hostfs.New(root), Now: now}).Collect(context.Background(), &r); err != nil {
		t.Fatal(err)
	}
	p := r.UpdatePolicy
	if !reflect.DeepEqual(p.Schedule, []string{"Mon..Fri 03:30"}) || p.RandomDelaySeconds != 900 {
		t.Fatalf("schedule = %v, delay %d", p.Schedule, p.RandomDelaySeconds)
	}
	if p.LastTriggered == nil || !p.LastTriggered.Equal(stamp) {
		t.Fatalf("last triggered = %v", p.LastTriggered)
	}
	// The test root has no /etc/localtime, so times are UTC.
	if want := time.Date(2026, 12, 2, 3, 30, 0, 0, time.UTC); p.NextRun == nil || !p.NextRun.Equal(want) {
		t.Fatalf("next run = %v, want %v", p.NextRun, want)
	}
}
