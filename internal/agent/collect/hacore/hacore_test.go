package hacore

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stamp/hafleet/internal/report"
	"github.com/stamp/hafleet/internal/ws/wstest"
)

var responses = map[string]string{
	"get_config": `{"version":"2026.11.2","location_name":"Hemma"}`,
	"config/entity_registry/list": `[
		{"entity_id":"update.home_assistant_core_update","platform":"hassio"},
		{"entity_id":"update.kamin_firmware","platform":"esphome"},
		{"entity_id":"update.zigbee2mqtt_bridge","platform":"mqtt"}]`,
	"get_states": `[
		{"entity_id":"light.kok","state":"on","attributes":{}},
		{"entity_id":"update.home_assistant_core_update","state":"on","attributes":{"installed_version":"2026.11.2","latest_version":"2026.11.3"}},
		{"entity_id":"update.kamin_firmware","state":"on","attributes":{"installed_version":"2026.10.1","latest_version":"2026.11.0","title":"ESPHome"}},
		{"entity_id":"update.zigbee2mqtt_bridge","state":"off","attributes":{"installed_version":"2.6.3","latest_version":"2.7.0","skipped_version":"2.7.0","friendly_name":"Zigbee2MQTT Bridge"}}]`,
	"backup/info": `{"backups":[
		{"backup_id":"a","name":"Automatic backup 2026.11.2","date":"2026-11-29T03:05:00+00:00","agents":{"backup.local":{"size":22000000},"google_drive.abc":{"size":22000000}},"with_automatic_settings":true},
		{"backup_id":"b","name":"Older","date":"2026-11-20T03:05:00+00:00","agents":{"backup.local":{"size":30700000}}}],
		"last_attempted_automatic_backup":"2026-11-30T03:05:00+00:00",
		"last_completed_automatic_backup":"2026-11-29T03:06:00+00:00",
		"next_automatic_backup":"2026-12-01T03:05:00+00:00"}`,
	"backup/agents/info": `{"agents":[{"agent_id":"backup.local","name":"local"},{"agent_id":"google_drive.abc","name":"Google Drive"}]}`,
	"backup/config/info": `{"config":{"create_backup":{"agent_ids":["backup.local","google_drive.abc"]},"schedule":{"recurrence":"custom_days","days":["sun"],"time":"04:16"}}}`,
	"repairs/list_issues": `{"issues":[
		{"domain":"homeassistant","issue_id":"deprecated_yaml_x","severity":"warning","ignored":false,"dismissed_version":null},
		{"domain":"hacs","issue_id":"restart_required_286186485_tags/v3.3.9","severity":"warning","translation_key":"restart_required","translation_placeholders":{"name":"Scheduler component"}},
		{"domain":"zha","issue_id":"radio","severity":"critical","translation_key":"inconsistent_network_settings"},
		{"domain":"hacs","issue_id":"old","severity":"error","ignored":true}]}`,
}

func fakeHA(t *testing.T, token string, overrides map[string]string) *httptest.Server {
	srv := httptest.NewServer(wstest.Handler(func(c *wstest.ServerConn) {
		c.WriteJSON(map[string]string{"type": "auth_required", "ha_version": "2026.11.2"})
		var auth map[string]string
		if err := c.ReadJSON(&auth); err != nil {
			return
		}
		if auth["access_token"] != token {
			c.WriteJSON(map[string]string{"type": "auth_invalid", "message": "Invalid access token"})
			return
		}
		c.WriteJSON(map[string]string{"type": "auth_ok"})
		for {
			var cmd struct {
				ID   int    `json:"id"`
				Type string `json:"type"`
			}
			if err := c.ReadJSON(&cmd); err != nil {
				return
			}
			// An unrelated event first, to check that it is skipped.
			c.WriteJSON(map[string]any{"id": 999, "type": "event", "event": map[string]string{}})
			body, ok := overrides[cmd.Type]
			if !ok {
				body, ok = responses[cmd.Type]
			}
			if !ok || body == "" {
				c.WriteJSON(map[string]any{"id": cmd.ID, "type": "result", "success": false,
					"error": map[string]string{"code": "unknown_command", "message": "Unknown command."}})
				continue
			}
			c.WriteJSON(map[string]any{"id": cmd.ID, "type": "result", "success": true, "result": json.RawMessage(body)})
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func wsURL(srv *httptest.Server) string { return WSURL(srv.URL) }

func TestCollect(t *testing.T) {
	srv := fakeHA(t, "tok", nil)
	r := report.Report{
		// As left by the Supervisor collector on HAOS.
		Components: []report.Component{{Type: report.ComponentHACore, Name: "core", Installed: "2026.11.2", Latest: "2026.11.3"}},
		Backups:    []report.Backup{{Type: "ha-backup", Name: "from supervisor"}, {Type: "restic", Name: "other"}},
	}
	if err := (Collector{URL: wsURL(srv), Token: "tok"}).Collect(context.Background(), &r); err != nil {
		t.Fatal(err)
	}

	byName := map[string]report.Component{}
	for _, c := range r.Components {
		byName[c.Name] = c
	}
	if len(r.Components) != 3 {
		t.Fatalf("components = %+v", r.Components)
	}
	if c := byName["update.kamin_firmware"]; !c.UpdateAvailable || c.Latest != "2026.11.0" || c.Extra["title"] != "ESPHome" || c.Extra["platform"] != "esphome" {
		t.Fatalf("esphome update = %+v", c)
	}
	if c := byName["update.zigbee2mqtt_bridge"]; c.UpdateAvailable || c.Extra["skipped"] != "2.7.0" || c.Extra["title"] != "Zigbee2MQTT Bridge" {
		t.Fatalf("skipped update = %+v", c)
	}
	if _, dup := byName["update.home_assistant_core_update"]; dup {
		t.Fatal("hassio update entity not skipped")
	}

	if len(r.Backups) != 2 || r.Backups[0].Type != "restic" {
		t.Fatalf("backups = %+v", r.Backups)
	}
	b := r.Backups[1]
	if b.Type != "ha-backup" || !b.Offsite || b.Location != "backup.local,google_drive.abc" || b.Name != "Automatic backup" {
		t.Fatalf("ha backup = %+v", b)
	}
	if b.LastSuccess == nil || !b.LastSuccess.Equal(time.Date(2026, 11, 29, 3, 6, 0, 0, time.UTC)) {
		t.Fatalf("last success = %v", b.LastSuccess)
	}
	// The last attempt (30th) is newer than the last completed (29th): it failed.
	if b.LastAttemptOK == nil || *b.LastAttemptOK {
		t.Fatalf("last attempt ok = %v", b.LastAttemptOK)
	}
	if len(r.BackupLocations) != 2 {
		t.Fatalf("locations = %+v", r.BackupLocations)
	}
	gd, local := r.BackupLocations[0], r.BackupLocations[1]
	if gd.Name != "Google Drive" || !gd.Offsite || !gd.Automatic || gd.Count != 1 || gd.TotalBytes != 22000000 || gd.LatestBytes != 22000000 {
		t.Errorf("google drive = %+v", gd)
	}
	if local.Name != "This host" || local.Offsite || local.Count != 2 || local.TotalBytes != 52700000 || local.LatestBytes != 22000000 {
		t.Errorf("local = %+v", local)
	}
	if b.SizeBytes != 22000000 {
		t.Errorf("latest size = %d", b.SizeBytes)
	}
	if b.Schedule == nil || b.Schedule.Recurrence != "custom_days" || strings.Join(b.Schedule.Days, ",") != "sun" || b.Schedule.Time != "04:16" ||
		b.NextAttempt == nil || !b.NextAttempt.Equal(time.Date(2026, 12, 1, 3, 5, 0, 0, time.UTC)) {
		t.Fatalf("schedule = %+v next = %v", b.Schedule, b.NextAttempt)
	}
	if strings.Join(r.Health.Issues, ";") != "repair (Home Assistant): deprecated_yaml_x;"+
		"repair (HACS): restart required, Scheduler component;"+
		"repair (ZHA): inconsistent network settings [critical]" {
		t.Fatalf("issues = %v", r.Health.Issues)
	}
}

func TestContainerWithoutCoreComponent(t *testing.T) {
	srv := fakeHA(t, "tok", map[string]string{
		"backup/agents/info":  `{"agents":[{"agent_id":"backup.local","name":"local"},{"agent_id":"google_drive.abc","name":"Google Drive"}]}`,
		"backup/config/info":  `{"config":{"create_backup":{"agent_ids":["backup.local"]},"schedule":{"recurrence":"never"}}}`,
		"repairs/list_issues": "", // older HA without repairs: an error, the rest still works
	})
	var r report.Report
	err := (Collector{URL: wsURL(srv), Token: "tok"}).Collect(context.Background(), &r)
	if err == nil || !strings.Contains(err.Error(), "repairs/list_issues") {
		t.Fatalf("err = %v", err)
	}
	if r.Components[0].Type != report.ComponentHACore || r.Components[0].Installed != "2026.11.2" {
		t.Fatalf("core component = %+v", r.Components[0])
	}
	if b := r.Backups[0]; b.Offsite || b.Location != "backup.local" {
		t.Fatalf("backup = %+v", b)
	}
	if len(r.Health.Issues) != 1 || r.Health.Issues[0] != "automatic backups are turned off" {
		t.Fatalf("issues = %v", r.Health.Issues)
	}
}

func TestBadToken(t *testing.T) {
	srv := fakeHA(t, "tok", nil)
	var r report.Report
	err := (Collector{URL: wsURL(srv), Token: "wrong"}).Collect(context.Background(), &r)
	if err == nil || !strings.Contains(err.Error(), "token rejected") {
		t.Fatalf("err = %v", err)
	}
}

func TestWSURL(t *testing.T) {
	cases := map[string]string{
		"http://homeassistant:8123":          "ws://homeassistant:8123/api/websocket",
		"https://ha.example.se/":             "wss://ha.example.se/api/websocket",
		"ws://supervisor/core/websocket":     "ws://supervisor/core/websocket",
		"http://10.0.0.5:8123/api/websocket": "ws://10.0.0.5:8123/api/websocket",
	}
	for in, want := range cases {
		if got := WSURL(in); got != want {
			t.Errorf("WSURL(%q) = %q, want %q", in, got, want)
		}
	}
}
