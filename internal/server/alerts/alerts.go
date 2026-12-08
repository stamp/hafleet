// Package alerts turns status checks into alerts with a lifecycle and
// decides when to notify.
//
//   - A check at warn or crit level opens an alert; the alert closes on its
//     own when the check clears.
//   - Critical alerts notify at once; warnings go into the daily digest.
//   - Acknowledging silences an alert until it escalates; snoozing silences
//     it until a time, after which it notifies again if still critical.
//   - A problem must last for the alert delay before it becomes an alert;
//     one that clears sooner leaves no trace.
//   - Some checks have a grace period before they notify at all (pending
//     security updates are usually installed by unattended-upgrades).
package alerts

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/stamp/hafleet/internal/server/notify"
	"github.com/stamp/hafleet/internal/server/status"
	"github.com/stamp/hafleet/internal/server/store"
)

// Config controls notifications.
type Config struct {
	PublicURL string // base URL for links, e.g. https://hafleet.example.se
	// Digest is the local time of day for the daily summary ("07:00"); empty disables it.
	Digest   string
	Location *time.Location
}

// Engine keeps alerts in sync with checks. It is safe for concurrent use
// as long as the store is; Sync for one host must not run concurrently
// with itself (the server serialises it).
type Engine struct {
	st  store.Store
	n   notify.Notifier
	cfg Config
	log *slog.Logger
	now func() time.Time

	mu sync.Mutex
	// pending is when each problem that is not an alert yet was first
	// seen, per host and check key. It lives in memory: after a restart a
	// problem waits for the delay again.
	pending map[string]map[string]time.Time
}

// New returns an Engine. n may be nil (no notifications).
func New(st store.Store, n notify.Notifier, cfg Config, log *slog.Logger, now func() time.Time) *Engine {
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if cfg.Location == nil {
		cfg.Location = time.Local
	}
	return &Engine{st: st, n: n, cfg: cfg, log: log, now: now, pending: map[string]map[string]time.Time{}}
}

// AlertDelay is how long a check must stay at warn or crit before it
// becomes an alert. Offline already has its own thresholds.
func AlertDelay(key string, th status.Thresholds) time.Duration {
	if key == "offline" {
		return 0
	}
	return th.AlertDelay.D()
}

// firstSeen records when a problem was first seen and forgets problems
// that are no longer active or became alerts. It returns the first-seen
// time for each key in waiting.
func (e *Engine) firstSeen(hostID string, waiting map[string]bool, now time.Time) map[string]time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	old := e.pending[hostID]
	cur := make(map[string]time.Time, len(waiting))
	for key := range waiting {
		t, ok := old[key]
		if !ok {
			t = now
		}
		cur[key] = t
	}
	if len(cur) == 0 {
		delete(e.pending, hostID)
	} else {
		e.pending[hostID] = cur
	}
	return cur
}

// Pending lists the problems on a host that are waiting for the alert
// delay, with when they were first seen.
func (e *Engine) Pending(hostID string) map[string]time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]time.Time, len(e.pending[hostID]))
	for k, v := range e.pending[hostID] {
		out[k] = v
	}
	return out
}

func (e *Engine) hostURL(hostID string) string {
	if e.cfg.PublicURL == "" {
		return ""
	}
	return strings.TrimRight(e.cfg.PublicURL, "/") + "/hosts/" + hostID
}

// GracePeriod returns how long an alert must be open before it notifies.
func GracePeriod(key string, th status.Thresholds) time.Duration {
	if key == "security-updates" {
		return th.SecurityNotifyAfter.D()
	}
	return 0
}

// Silenced reports whether an alert is acknowledged or snoozed at t.
func Silenced(a store.Alert, t time.Time) bool {
	return a.AckedAt != nil || (a.SnoozedUntil != nil && t.Before(*a.SnoozedUntil))
}

func (e *Engine) item(a store.Alert, host store.HostSummary) notify.Item {
	return notify.Item{
		AlertID: a.ID, Host: host.DisplayName(), Hostname: host.Hostname, HostID: host.ID, Tags: host.Tags, Key: a.Key,
		Level: status.Level(a.Level).String(), Title: a.Title, Detail: a.Detail, OpenedAt: a.OpenedAt,
		URL: e.hostURL(host.ID),
	}
}

func (e *Engine) send(ctx context.Context, ev notify.Event) error {
	if e.n == nil {
		return nil
	}
	ev.Time = e.now()
	return e.n.Send(ctx, ev)
}

// Sync updates the alerts of one host from its current checks, sends the
// notifications that are due and publishes the host state.
func (e *Engine) Sync(ctx context.Context, host store.HostSummary, checks []status.Check, th status.Thresholds) error {
	now := e.now()
	open, err := e.st.ListAlerts(ctx, store.AlertFilter{HostID: host.ID, OpenOnly: true})
	if err != nil {
		return err
	}
	byKey := map[string]store.Alert{}
	for _, a := range open {
		byKey[a.Key] = a
	}

	active := map[string]status.Check{}
	if !host.Revoked {
		for _, c := range checks {
			if c.Level >= status.Warn {
				active[c.Key] = c
			}
		}
	}

	// New problems wait for the alert delay first.
	waiting := map[string]bool{}
	for key := range active {
		if _, exists := byKey[key]; !exists {
			waiting[key] = true
		}
	}
	seen := e.firstSeen(host.ID, waiting, now)
	stillWaiting := map[string]bool{}
	for key := range waiting {
		if now.Sub(seen[key]) < AlertDelay(key, th) {
			stillWaiting[key] = true
		}
	}
	// Problems that became alerts are no longer pending.
	e.firstSeen(host.ID, stillWaiting, now)

	var errs []error
	var current []store.Alert
	for key, c := range active {
		if stillWaiting[key] {
			continue
		}
		a, exists := byKey[key]
		switch {
		case !exists:
			a = store.Alert{HostID: host.ID, Key: key, Area: string(c.Area), Level: int(c.Level),
				Title: c.Title, Detail: c.Detail, OpenedAt: seen[key], UpdatedAt: now}
		case a.Level != int(c.Level) || a.Title != c.Title || a.Detail != c.Detail:
			if int(c.Level) > a.Level {
				a.AckedAt = nil // an escalation needs attention again
			}
			a.Level, a.Title, a.Detail, a.UpdatedAt = int(c.Level), c.Title, c.Detail, now
		default:
			current = append(current, a)
			continue
		}
		saved, err := e.st.SaveAlert(ctx, a)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		current = append(current, saved)
	}

	// Close alerts whose check cleared.
	for key, a := range byKey {
		if _, ok := active[key]; ok {
			continue
		}
		closed := now
		a.ClosedAt, a.UpdatedAt = &closed, now
		if _, err := e.st.SaveAlert(ctx, a); err != nil {
			errs = append(errs, err)
			continue
		}
		if a.NotifiedLevel >= int(status.Crit) {
			ev := notify.Event{Kind: notify.KindResolved, Level: "ok", Title: "Resolved: " + a.Title,
				URL: e.hostURL(host.ID), Items: []notify.Item{e.item(a, host)}}
			if err := e.send(ctx, ev); err != nil {
				e.log.Error("send resolved notification", "alert", a.ID, "err", err)
			}
		}
	}

	// Notify critical alerts that are due.
	for i, a := range current {
		if a.Level < int(status.Crit) || a.NotifiedLevel >= a.Level || Silenced(a, now) || now.Sub(a.OpenedAt) < GracePeriod(a.Key, th) {
			continue
		}
		kind := notify.KindOpened
		if a.NotifiedLevel > 0 {
			kind = notify.KindEscalated
		}
		ev := notify.Event{Kind: kind, Level: "crit", Title: a.Title, URL: e.hostURL(host.ID), Items: []notify.Item{e.item(a, host)}}
		if err := e.send(ctx, ev); err != nil {
			e.log.Error("send notification", "alert", a.ID, "err", err)
			continue // retried on the next sync
		}
		t := now
		a.NotifiedLevel, a.NotifiedAt = a.Level, &t
		if saved, err := e.st.SaveAlert(ctx, a); err != nil {
			errs = append(errs, err)
		} else {
			current[i] = saved
		}
	}

	e.publishState(ctx, host, current)
	return errors.Join(errs...)
}

func (e *Engine) publishState(ctx context.Context, host store.HostSummary, open []store.Alert) {
	p, ok := e.n.(notify.StatePublisher)
	if !ok {
		return
	}
	now := e.now()
	state := notify.HostState{HostID: host.ID, Name: host.DisplayName(), Hostname: host.Hostname, Tags: host.Tags, Kind: host.Kind,
		AgentVersion: host.AgentVersion, Level: "ok", OpenAlerts: len(open), Areas: map[string]string{},
		Alerts: []notify.AlertState{}, URL: e.hostURL(host.ID), Revoked: host.Revoked}
	if !host.LastSeen.IsZero() {
		t := host.LastSeen.UTC()
		state.LastSeen = &t
	}
	for _, area := range []status.Area{status.AreaOnline, status.AreaUpdates, status.AreaBackup, status.AreaHealth} {
		state.Areas[string(area)] = "ok"
	}
	sorted := append([]store.Alert(nil), open...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Level != sorted[j].Level {
			return sorted[i].Level > sorted[j].Level
		}
		return sorted[i].OpenedAt.Before(sorted[j].OpenedAt)
	})
	worst, areaWorst := -1, map[string]int{}
	for _, a := range sorted {
		silenced := Silenced(a, now)
		state.Alerts = append(state.Alerts, notify.AlertState{ID: a.ID, Key: a.Key, Area: a.Area,
			Level: status.Level(a.Level).String(), Title: a.Title, Detail: a.Detail, OpenedAt: a.OpenedAt.UTC(), Silenced: silenced})
		if silenced {
			continue
		}
		state.ActiveAlerts++
		if a.Level > worst {
			worst = a.Level
			state.Level, state.Problem = status.Level(a.Level).String(), a.Title
		}
		if w, seen := areaWorst[a.Area]; !seen || a.Level > w {
			areaWorst[a.Area] = a.Level
			state.Areas[a.Area] = status.Level(a.Level).String()
		}
	}
	if err := p.PublishHostState(ctx, host.ID, state); err != nil {
		e.log.Warn("publish host state", "host", host.ID, "err", err)
	}
}

// Ack acknowledges an alert.
func (e *Engine) Ack(ctx context.Context, id int64) (store.Alert, error) {
	a, err := e.st.GetAlert(ctx, id)
	if err != nil {
		return a, err
	}
	if a.ClosedAt != nil {
		return a, errors.New("alert is closed")
	}
	t := e.now()
	a.AckedAt = &t
	return e.st.SaveAlert(ctx, a)
}

// Unack removes an acknowledgement.
func (e *Engine) Unack(ctx context.Context, id int64) (store.Alert, error) {
	a, err := e.st.GetAlert(ctx, id)
	if err != nil {
		return a, err
	}
	a.AckedAt, a.SnoozedUntil = nil, nil
	return e.st.SaveAlert(ctx, a)
}

// Snooze silences an alert for d. If it is still critical afterwards, it
// notifies again.
func (e *Engine) Snooze(ctx context.Context, id int64, d time.Duration) (store.Alert, error) {
	if d <= 0 || d > 90*24*time.Hour {
		return store.Alert{}, fmt.Errorf("snooze must be between 0 and 90 days")
	}
	a, err := e.st.GetAlert(ctx, id)
	if err != nil {
		return a, err
	}
	if a.ClosedAt != nil {
		return a, errors.New("alert is closed")
	}
	until := e.now().Add(d)
	a.SnoozedUntil, a.NotifiedLevel = &until, 0
	return e.st.SaveAlert(ctx, a)
}

const digestKey = "alerts:last_digest"

// DigestDue reports whether the daily digest should be sent at now, and
// the local date it is for.
func (e *Engine) DigestDue(ctx context.Context) (bool, string) {
	if e.cfg.Digest == "" {
		return false, ""
	}
	at, err := time.Parse("15:04", e.cfg.Digest)
	if err != nil {
		return false, ""
	}
	local := e.now().In(e.cfg.Location)
	date := local.Format("2006-01-02")
	if local.Hour()*60+local.Minute() < at.Hour()*60+at.Minute() {
		return false, date
	}
	last, err := e.st.GetKV(ctx, digestKey)
	if err == nil && string(last) == date {
		return false, date
	}
	return true, date
}

// SendDigest sends the daily summary of open, unsilenced alerts if it is
// due. thresholds returns the thresholds for a site.
func (e *Engine) SendDigest(ctx context.Context, thresholds func(h store.Host) status.Thresholds) error {
	due, date := e.DigestDue(ctx)
	if !due {
		return nil
	}
	now := e.now()
	hosts, err := e.st.ListHosts(ctx)
	if err != nil {
		return err
	}
	byID := map[string]store.HostSummary{}
	for _, h := range hosts {
		byID[h.ID] = h
	}
	open, err := e.st.ListAlerts(ctx, store.AlertFilter{OpenOnly: true})
	if err != nil {
		return err
	}
	var items []notify.Item
	crit := 0
	for _, a := range open {
		h, ok := byID[a.HostID]
		if !ok || h.Revoked || Silenced(a, now) || now.Sub(a.OpenedAt) < GracePeriod(a.Key, thresholds(h.Host)) {
			continue
		}
		if a.Level >= int(status.Crit) {
			crit++
		}
		items = append(items, e.item(a, h))
	}
	if len(items) > 0 {
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].Level != items[j].Level {
				return items[i].Level == "crit"
			}
			return items[i].Host < items[j].Host
		})
		title := fmt.Sprintf("hafleet: %d open alerts", len(items))
		if crit > 0 {
			title = fmt.Sprintf("hafleet: %d open alerts (%d critical)", len(items), crit)
		}
		level := "warn"
		if crit > 0 {
			level = "crit"
		}
		ev := notify.Event{Kind: notify.KindDigest, Level: level, Title: title,
			Body: "Daily summary for " + date + ".", URL: strings.TrimRight(e.cfg.PublicURL, "/") + "/alerts", Items: items}
		if err := e.send(ctx, ev); err != nil {
			return fmt.Errorf("send digest: %w", err)
		}
	}
	return e.st.SetKV(ctx, digestKey, []byte(date), now)
}
