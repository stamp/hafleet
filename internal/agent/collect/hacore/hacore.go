// Package hacore collects from the Home Assistant Core WebSocket API:
// version, update entities, backup status and repairs. It is used both in
// the HA app (through the Supervisor proxy) and for Home Assistant
// Container (with a long-lived access token).
package hacore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/stamp/hafleet/internal/report"
	"github.com/stamp/hafleet/internal/ws"
)

// SupervisorURL is the Core WebSocket API as seen from an HA app.
const SupervisorURL = "ws://supervisor/core/websocket"

// Collector implements collect.Collector.
type Collector struct {
	// URL is the WebSocket endpoint: SupervisorURL in the HA app, or
	// ws(s)://host:8123/api/websocket for Home Assistant Container.
	URL   string
	Token string
}

func (Collector) Name() string { return "ha-core" }

// WSURL turns an HA base URL (http://host:8123) into its WebSocket URL.
func WSURL(base string) string {
	base = strings.TrimRight(base, "/")
	switch {
	case strings.HasPrefix(base, "https://"):
		base = "wss://" + strings.TrimPrefix(base, "https://")
	case strings.HasPrefix(base, "http://"):
		base = "ws://" + strings.TrimPrefix(base, "http://")
	}
	if strings.HasSuffix(base, "/api/websocket") || strings.HasSuffix(base, "/core/websocket") {
		return base
	}
	return base + "/api/websocket"
}

type client struct {
	c  *ws.Conn
	id int
}

type result struct {
	ID      int             `json:"id"`
	Type    string          `json:"type"`
	Success bool            `json:"success"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (cl *client) call(typ string, v any) error {
	cl.id++
	if err := cl.c.WriteJSON(map[string]any{"id": cl.id, "type": typ}); err != nil {
		return err
	}
	for {
		var r result
		if err := cl.c.ReadJSON(&r); err != nil {
			return fmt.Errorf("%s: %w", typ, err)
		}
		if r.ID != cl.id || r.Type != "result" {
			continue // events or stale replies
		}
		if !r.Success {
			msg := "failed"
			if r.Error != nil {
				msg = r.Error.Code + ": " + r.Error.Message
			}
			return fmt.Errorf("%s: %s", typ, msg)
		}
		return json.Unmarshal(r.Result, v)
	}
}

func connect(ctx context.Context, url, token string) (*client, error) {
	c, err := ws.Dial(ctx, url, nil)
	if err != nil {
		return nil, err
	}
	var hello struct {
		Type      string `json:"type"`
		HAVersion string `json:"ha_version"`
		Message   string `json:"message"`
	}
	if err := c.ReadJSON(&hello); err != nil {
		c.Close()
		return nil, fmt.Errorf("read greeting from Home Assistant: %w", err)
	}
	if hello.Type != "auth_required" {
		c.Close()
		return nil, fmt.Errorf("unexpected greeting from Home Assistant: %q", hello.Type)
	}
	if err := c.WriteJSON(map[string]string{"type": "auth", "access_token": token}); err != nil {
		c.Close()
		return nil, err
	}
	if err := c.ReadJSON(&hello); err != nil {
		c.Close()
		return nil, err
	}
	if hello.Type != "auth_ok" {
		c.Close()
		return nil, fmt.Errorf("token rejected by Home Assistant: %s", hello.Message)
	}
	return &client{c: c}, nil
}

type state struct {
	EntityID   string         `json:"entity_id"`
	State      string         `json:"state"`
	Attributes map[string]any `json:"attributes"`
}

type registryEntry struct {
	EntityID string `json:"entity_id"`
	Platform string `json:"platform"`
}

type backupInfo struct {
	Backups []struct {
		BackupID string                     `json:"backup_id"`
		Name     string                     `json:"name"`
		Date     time.Time                  `json:"date"`
		Agents   map[string]json.RawMessage `json:"agents"`
		AgentIDs []string                   `json:"agent_ids"`
		Auto     bool                       `json:"with_automatic_settings"`
	} `json:"backups"`
	LastAttempted *time.Time `json:"last_attempted_automatic_backup"`
	LastCompleted *time.Time `json:"last_completed_automatic_backup"`
	Next          *time.Time `json:"next_automatic_backup"`
}

type backupAgents struct {
	Agents []struct {
		AgentID string `json:"agent_id"`
		Name    string `json:"name"`
	} `json:"agents"`
}

type agentCopy struct {
	Size uint64 `json:"size"`
}

type backupConfig struct {
	Config struct {
		CreateBackup struct {
			AgentIDs []string `json:"agent_ids"`
		} `json:"create_backup"`
		Schedule struct {
			Recurrence string   `json:"recurrence"`
			Days       []string `json:"days"`
			Time       *string  `json:"time"`
		} `json:"schedule"`
	} `json:"config"`
}

type issues struct {
	Issues []repairIssue `json:"issues"`
}

type repairIssue struct {
	Domain         string            `json:"domain"`
	IssueID        string            `json:"issue_id"`
	Severity       string            `json:"severity"`
	Ignored        bool              `json:"ignored"`
	Dismiss        string            `json:"dismissed_version"`
	TranslationKey string            `json:"translation_key"`
	Placeholders   map[string]string `json:"translation_placeholders"`
}

var domainNames = map[string]string{
	"hacs": "HACS", "homeassistant": "Home Assistant", "hassio": "Supervisor", "mqtt": "MQTT",
	"zha": "ZHA", "esphome": "ESPHome", "zwave_js": "Z-Wave", "backup": "Backup",
}

// describe turns a repair into a readable line, e.g.
// "repair (HACS): restart required, Scheduler component". The issue id is
// only used when the issue has no translation key. Error and critical
// repairs end in "[error]" or "[critical]", which the server uses as level.
func (i repairIssue) describe() string {
	domain := domainNames[i.Domain]
	if domain == "" {
		domain = i.Domain
	}
	text := i.IssueID
	if i.TranslationKey != "" {
		text = strings.ReplaceAll(i.TranslationKey, "_", " ")
	}
	for _, k := range []string{"name", "title", "integration_title", "integration", "addon", "add_on", "entity_id"} {
		if v := i.Placeholders[k]; v != "" && len(v) <= 80 {
			text += ", " + v
			break
		}
	}
	if v := i.Placeholders["version"]; v != "" && len(v) <= 40 {
		text += " " + v
	}
	line := "repair (" + domain + "): " + text
	if i.Severity == "error" || i.Severity == "critical" {
		line += " [" + i.Severity + "]"
	}
	return line
}

func str(m map[string]any, k string) string {
	if v, ok := m[k].(string); ok {
		return v
	}
	return ""
}

// IsLocalAgent reports whether a backup agent stores on the host itself.
func IsLocalAgent(id string) bool {
	return id == "backup.local" || id == "hassio.local" || strings.HasSuffix(id, ".local")
}

func (c Collector) Collect(ctx context.Context, r *report.Report) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cl, err := connect(ctx, c.URL, c.Token)
	if err != nil {
		return err
	}
	defer cl.c.Close()

	var errs []error
	var cfg struct {
		Version string `json:"version"`
	}
	if err := cl.call("get_config", &cfg); err != nil {
		errs = append(errs, err)
	} else {
		found := false
		for i := range r.Components {
			if r.Components[i].Type == report.ComponentHACore {
				found = true
				if r.Components[i].Installed == "" {
					r.Components[i].Installed = cfg.Version
				}
			}
		}
		if !found {
			r.Components = append(r.Components, report.Component{Type: report.ComponentHACore, Name: "core", Installed: cfg.Version})
		}
	}

	// Update entities from the hassio integration duplicate what the
	// Supervisor collector reports, so they are skipped.
	platform := map[string]string{}
	var reg []registryEntry
	if err := cl.call("config/entity_registry/list", &reg); err != nil {
		errs = append(errs, err)
	}
	for _, e := range reg {
		platform[e.EntityID] = e.Platform
	}
	var states []state
	if err := cl.call("get_states", &states); err != nil {
		errs = append(errs, err)
	}
	sort.Slice(states, func(i, j int) bool { return states[i].EntityID < states[j].EntityID })
	for _, s := range states {
		if !strings.HasPrefix(s.EntityID, "update.") || platform[s.EntityID] == "hassio" {
			continue
		}
		comp := report.Component{
			Type: report.ComponentHAUpdateEntity, Name: s.EntityID,
			Installed: str(s.Attributes, "installed_version"), Latest: str(s.Attributes, "latest_version"),
			UpdateAvailable: s.State == "on",
			Extra:           map[string]string{"title": str(s.Attributes, "title"), "platform": platform[s.EntityID]},
		}
		if comp.Extra["title"] == "" {
			comp.Extra["title"] = str(s.Attributes, "friendly_name")
		}
		if sk := str(s.Attributes, "skipped_version"); sk != "" {
			comp.Extra["skipped"] = sk
		}
		if s.State == "unavailable" {
			comp.Extra["state"] = "unavailable"
		}
		r.Components = append(r.Components, comp)
	}

	if b, err := c.backups(cl); err != nil {
		errs = append(errs, err)
	} else if b != nil {
		// Core's backup manager knows more than the Supervisor list
		// (locations, automatic schedule), so it replaces that entry.
		kept := r.Backups[:0]
		for _, old := range r.Backups {
			if old.Type != "ha-backup" {
				kept = append(kept, old)
			}
		}
		r.Backups = append(kept, b.backup)
		r.BackupLocations = b.locations
		if b.scheduleOff {
			r.Health.Issues = append(r.Health.Issues, "automatic backups are turned off")
		}
	}

	var iss issues
	if err := cl.call("repairs/list_issues", &iss); err != nil {
		errs = append(errs, err)
	} else {
		for _, i := range iss.Issues {
			if i.Ignored || i.Dismiss != "" {
				continue
			}
			r.Health.Issues = append(r.Health.Issues, i.describe())
		}
	}
	return errors.Join(errs...)
}

type backupResult struct {
	backup      report.Backup
	locations   []report.BackupLocation
	scheduleOff bool
}

// locations sums up what each backup agent stores: count, total size and
// the newest backup with its size.
func locations(info backupInfo, names map[string]string) []report.BackupLocation {
	byID := map[string]*report.BackupLocation{}
	for _, bk := range info.Backups {
		copies := map[string]agentCopy{}
		for id, raw := range bk.Agents {
			var c agentCopy
			_ = json.Unmarshal(raw, &c)
			copies[id] = c
		}
		for _, id := range bk.AgentIDs {
			if _, ok := copies[id]; !ok {
				copies[id] = agentCopy{}
			}
		}
		for id, c := range copies {
			l := byID[id]
			if l == nil {
				l = &report.BackupLocation{ID: id, Name: names[id], Offsite: !IsLocalAgent(id)}
				if l.Name == "" {
					l.Name = id
				}
				if IsLocalAgent(id) {
					l.Name = "This host"
				}
				byID[id] = l
			}
			l.Count++
			l.TotalBytes += c.Size
			l.Automatic = l.Automatic || bk.Auto
			if d := bk.Date.UTC(); l.Latest == nil || d.After(*l.Latest) {
				l.Latest, l.LatestBytes = &d, c.Size
			}
		}
	}
	out := make([]report.BackupLocation, 0, len(byID))
	for _, l := range byID {
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Automatic != out[j].Automatic {
			return out[i].Automatic
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func (c Collector) backups(cl *client) (*backupResult, error) {
	var info backupInfo
	if err := cl.call("backup/info", &info); err != nil {
		return nil, err
	}
	var conf backupConfig
	confErr := cl.call("backup/config/info", &conf)
	names := map[string]string{}
	var ag backupAgents
	if cl.call("backup/agents/info", &ag) == nil {
		for _, a := range ag.Agents {
			names[a.AgentID] = a.Name
		}
	}

	res := &backupResult{backup: report.Backup{Type: "ha-backup", Name: "Home Assistant"}}
	b := &res.backup

	var newest time.Time
	var newestAgents []string
	for _, bk := range info.Backups {
		if bk.Date.After(newest) {
			newest = bk.Date
			newestAgents = bk.AgentIDs
			if len(bk.Agents) > 0 {
				newestAgents = newestAgents[:0:0]
				for id := range bk.Agents {
					newestAgents = append(newestAgents, id)
				}
			}
		}
	}
	switch {
	case info.LastCompleted != nil:
		t := info.LastCompleted.UTC()
		b.LastSuccess = &t
	case !newest.IsZero():
		t := newest.UTC()
		b.LastSuccess = &t
	}
	if info.LastAttempted != nil {
		t := info.LastAttempted.UTC()
		b.LastAttempt = &t
		ok := info.LastCompleted != nil && !info.LastCompleted.Before(*info.LastAttempted)
		b.LastAttemptOK = &ok
	}

	agents := newestAgents
	if confErr == nil && len(conf.Config.CreateBackup.AgentIDs) > 0 {
		agents = conf.Config.CreateBackup.AgentIDs
		sc := conf.Config.Schedule
		res.scheduleOff = sc.Recurrence == "never"
		b.Name = "Automatic backup"
		if sc.Recurrence != "" {
			b.Schedule = &report.BackupSchedule{Recurrence: sc.Recurrence, Days: sc.Days}
			if sc.Time != nil {
				b.Schedule.Time = *sc.Time
			}
		}
		if info.Next != nil {
			t := info.Next.UTC()
			b.NextAttempt = &t
		}
	}
	sort.Strings(agents)
	b.Location = strings.Join(agents, ",")
	for _, a := range agents {
		if !IsLocalAgent(a) {
			b.Offsite = true
		}
	}
	res.locations = locations(info, names)
	// The newest backup's size (the same backup is the same size everywhere).
	var newestAt time.Time
	for _, l := range res.locations {
		if l.Latest != nil && !l.Latest.Before(newestAt) && l.LatestBytes > 0 {
			newestAt, b.SizeBytes = *l.Latest, l.LatestBytes
		}
	}
	return res, nil
}
