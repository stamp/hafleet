package haos

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stamp/hafleet/internal/report"
)

var responses = map[string]string{
	"/host/info":       `{"hostname":"homeassistant","operating_system":"Home Assistant OS 16.3","kernel":"6.12.20-haos","disk_total":28.5,"disk_free":14.25}`,
	"/info":            `{"arch":"aarch64","machine":"rpi4-64"}`,
	"/os/info":         `{"version":"16.3","version_latest":"16.3","update_available":false}`,
	"/core/info":       `{"version":"2026.11.2","version_latest":"2026.11.3","update_available":true,"image":"ghcr.io/home-assistant/raspberrypi4-64-homeassistant"}`,
	"/supervisor/info": `{"version":"2026.11.1","version_latest":"2026.11.1","update_available":false}`,
	"/addons":          `{"addons":[{"name":"Mosquitto broker","slug":"core_mosquitto","version":"6.5.1","version_latest":"6.5.2","update_available":true,"state":"started"}]}`,
	"/backups":         `{"backups":[{"slug":"a","name":"Gammal","date":"2026-11-27T03:00:00+00:00","type":"full","location":null},{"slug":"b","name":"Ny","date":"2026-11-29T03:00:00+00:00","type":"full","locations":[null,"nas"]},{"slug":"c","name":"Partial","date":"2026-11-29T05:00:00+00:00","type":"partial"}]}`,
	"/resolution/info": `{"unhealthy":[],"unsupported":["os"],"issues":[{"type":"free_space","context":"system"}]}`,
}

func fakeSupervisor(t *testing.T, failPath string) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, `{"result":"error","message":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		if r.URL.Path == failPath {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"result":"error","message":"forbidden"}`))
			return
		}
		data, ok := responses[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"result":"ok","data":` + data + `}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCollect(t *testing.T) {
	srv := fakeSupervisor(t, "")
	var r report.Report
	if err := (Collector{URL: srv.URL, Token: "tok"}).Collect(context.Background(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Host.Hostname != "homeassistant" || r.Host.OSVersion != "16.3" || r.Host.Arch != "aarch64" {
		t.Fatalf("host = %+v", r.Host)
	}
	if r.Health.DiskFreePct == nil || *r.Health.DiskFreePct != 50 {
		t.Fatalf("disk = %v", r.Health.DiskFreePct)
	}
	byName := map[string]report.Component{}
	for _, c := range r.Components {
		byName[c.Name] = c
	}
	if c := byName["core"]; !c.UpdateAvailable || c.Latest != "2026.11.3" || c.Type != report.ComponentHACore || c.Image != "ghcr.io/home-assistant/raspberrypi4-64-homeassistant:2026.11.2" {
		t.Fatalf("core = %+v", c)
	}
	if c := byName["core_mosquitto"]; c.Type != report.ComponentHAApp || c.Extra["title"] != "Mosquitto broker" {
		t.Fatalf("addon = %+v", c)
	}
	if len(r.Backups) != 1 || r.Backups[0].Name != "Ny" || r.Backups[0].Location != "local,nas" || !r.Backups[0].Offsite {
		t.Fatalf("backups = %+v", r.Backups)
	}
	if strings.Join(r.Health.Issues, ";") != "unsupported: os;issue: free_space/system" {
		t.Fatalf("issues = %v", r.Health.Issues)
	}
}

func TestCollectPartial(t *testing.T) {
	srv := fakeSupervisor(t, "/backups")
	var r report.Report
	err := (Collector{URL: srv.URL, Token: "tok"}).Collect(context.Background(), &r)
	if err == nil || !strings.Contains(err.Error(), "/backups") {
		t.Fatalf("err = %v", err)
	}
	if r.Host.Hostname == "" || len(r.Components) != 4 {
		t.Fatalf("other collectors should still run: %+v", r)
	}
}
