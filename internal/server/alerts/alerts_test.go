package alerts

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stamp/hafleet/internal/server/notify"
	"github.com/stamp/hafleet/internal/server/status"
	"github.com/stamp/hafleet/internal/server/store"
	"github.com/stamp/hafleet/internal/server/store/memstore"
)

type recorder struct {
	mu     sync.Mutex
	events []notify.Event
	states map[string]notify.HostState
	fail   bool
}

func (*recorder) Name() string { return "recorder" }

func (r *recorder) Send(_ context.Context, e notify.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail {
		return context.DeadlineExceeded
	}
	r.events = append(r.events, e)
	return nil
}

func (r *recorder) PublishHostState(_ context.Context, id string, s notify.HostState) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.states == nil {
		r.states = map[string]notify.HostState{}
	}
	r.states[id] = s
	return nil
}

func (r *recorder) take() []notify.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	ev := r.events
	r.events = nil
	return ev
}

type env struct {
	t    *testing.T
	st   *memstore.Store
	rec  *recorder
	e    *Engine
	now  time.Time
	host store.HostSummary
}

func newEnv(t *testing.T) *env {
	ctx := context.Background()
	en := &env{t: t, st: memstore.New(), rec: &recorder{}, now: time.Date(2026, 11, 30, 5, 0, 0, 0, time.UTC)}
	_ = en.st.CreateEnrollToken(ctx, []byte("t"), "Familjen", []string{"Familj"}, en.now.Add(time.Hour), en.now)
	h, _ := en.st.Enroll(ctx, []byte("t"), store.Host{ID: "h_1", Hostname: "ha-familjen", Kind: "linux", Secret: []byte("s")}, en.now)
	en.host = store.HostSummary{Host: h}
	loc, _ := time.LoadLocation("Europe/Stockholm")
	en.e = New(en.st, en.rec, Config{PublicURL: "https://hafleet.example/", Digest: "07:00", Location: loc}, nil, func() time.Time { return en.now })
	return en
}

func (en *env) sync(checks ...status.Check) {
	en.t.Helper()
	th := status.Defaults
	th.AlertDelay = 0 // these tests look at one sync at a time
	if err := en.e.Sync(context.Background(), en.host, checks, th); err != nil {
		en.t.Fatal(err)
	}
}

func (en *env) open() []store.Alert {
	a, _ := en.st.ListAlerts(context.Background(), store.AlertFilter{OpenOnly: true})
	return a
}

var (
	diskWarn    = status.Check{Area: status.AreaHealth, Key: "disk", Level: status.Warn, Title: "Low disk space (12% free)"}
	diskCrit    = status.Check{Area: status.AreaHealth, Key: "disk", Level: status.Crit, Title: "Disk almost full (3% free)"}
	offlineCrit = status.Check{Area: status.AreaOnline, Key: "offline", Level: status.Crit, Title: "Agent silent"}
	infoCheck   = status.Check{Area: status.AreaUpdates, Key: "updates", Level: status.Info, Title: "5 package updates pending"}
	securityW   = status.Check{Area: status.AreaUpdates, Key: "security-updates", Level: status.Warn, Title: "2 security updates pending"}
)

func TestLifecycle(t *testing.T) {
	en := newEnv(t)

	// Warnings and info open no notifications; info opens no alert.
	en.sync(diskWarn, infoCheck)
	if got := en.open(); len(got) != 1 || got[0].Key != "disk" {
		t.Fatalf("open = %+v", got)
	}
	if ev := en.rec.take(); len(ev) != 0 {
		t.Fatalf("warning notified: %+v", ev)
	}
	if s := en.rec.states["h_1"]; s.Level != "warn" || s.OpenAlerts != 1 || s.URL != "https://hafleet.example/hosts/h_1" {
		t.Fatalf("state = %+v", s)
	}

	// Escalation to critical notifies once, as "opened" (nothing sent before).
	en.now = en.now.Add(time.Minute)
	en.sync(diskCrit)
	ev := en.rec.take()
	if len(ev) != 1 || ev[0].Kind != notify.KindOpened || ev[0].Items[0].Title != diskCrit.Title || ev[0].Items[0].Host != "Familjen" {
		t.Fatalf("escalation events = %+v", ev)
	}
	en.sync(diskCrit)
	if ev := en.rec.take(); len(ev) != 0 {
		t.Fatalf("repeated notification: %+v", ev)
	}
	if got := en.open(); len(got) != 1 || got[0].Level != int(status.Crit) {
		t.Fatalf("alert not escalated in place: %+v", got)
	}

	// Clearing closes the alert and sends "resolved".
	en.sync()
	ev = en.rec.take()
	if len(ev) != 1 || ev[0].Kind != notify.KindResolved {
		t.Fatalf("resolve events = %+v", ev)
	}
	if len(en.open()) != 0 || en.rec.states["h_1"].Level != "ok" {
		t.Fatal("alert still open")
	}

	// A warning that clears is closed silently.
	en.sync(diskWarn)
	en.sync()
	if ev := en.rec.take(); len(ev) != 0 {
		t.Fatalf("silent close notified: %+v", ev)
	}
}

func TestAckAndSnooze(t *testing.T) {
	en := newEnv(t)
	ctx := context.Background()
	en.sync(diskWarn)
	a := en.open()[0]
	if st := en.rec.states[en.host.ID]; st.ActiveAlerts != 1 || st.Level != "warn" || st.Areas["health"] != "warn" ||
		len(st.Alerts) != 1 || st.Alerts[0].Silenced {
		t.Fatalf("state before ack = %+v", st)
	}
	if _, err := en.e.Ack(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	en.sync(diskWarn)
	if st := en.rec.states[en.host.ID]; st.ActiveAlerts != 0 || st.OpenAlerts != 1 || st.Level != "ok" ||
		st.Areas["health"] != "ok" || !st.Alerts[0].Silenced {
		t.Fatalf("state after ack = %+v", st)
	}
	// Escalation clears the acknowledgement and notifies.
	en.sync(diskCrit)
	if ev := en.rec.take(); len(ev) != 1 {
		t.Fatalf("escalation after ack: %+v", ev)
	}
	if en.open()[0].AckedAt != nil {
		t.Fatal("ack kept after escalation")
	}

	// Snooze: silent until it expires, then notifies again.
	if _, err := en.e.Snooze(ctx, a.ID, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	en.now = en.now.Add(12 * time.Hour)
	en.sync(diskCrit)
	if ev := en.rec.take(); len(ev) != 0 {
		t.Fatalf("notified while snoozed: %+v", ev)
	}
	en.now = en.now.Add(13 * time.Hour)
	en.sync(diskCrit)
	if ev := en.rec.take(); len(ev) != 1 || ev[0].Kind != notify.KindOpened {
		t.Fatalf("after snooze: %+v", ev)
	}

	if _, err := en.e.Snooze(ctx, a.ID, 0); err == nil {
		t.Fatal("zero snooze accepted")
	}
	if _, err := en.e.Unack(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	en.sync()
	if _, err := en.e.Ack(ctx, a.ID); err == nil {
		t.Fatal("ack of closed alert accepted")
	}
}

func TestFailedSendIsRetried(t *testing.T) {
	en := newEnv(t)
	en.rec.fail = true
	en.sync(offlineCrit)
	if en.open()[0].NotifiedLevel != 0 {
		t.Fatal("marked notified although sending failed")
	}
	en.rec.fail = false
	en.sync(offlineCrit)
	if ev := en.rec.take(); len(ev) != 1 {
		t.Fatalf("retry events = %+v", ev)
	}
}

func TestRevokedHostClosesAlerts(t *testing.T) {
	en := newEnv(t)
	en.sync(diskWarn)
	en.host.Revoked = true
	en.sync(diskWarn)
	if len(en.open()) != 0 {
		t.Fatal("revoked host keeps alerts")
	}
}

func TestDigest(t *testing.T) {
	en := newEnv(t)
	ctx := context.Background()
	th := func(store.Host) status.Thresholds { return status.Defaults }

	en.sync(diskWarn, securityW, offlineCrit)
	en.rec.take()

	// 05:00 UTC = 06:00 in Stockholm: before the digest time.
	if err := en.e.SendDigest(ctx, th); err != nil {
		t.Fatal(err)
	}
	if ev := en.rec.take(); len(ev) != 0 {
		t.Fatalf("digest sent early: %+v", ev)
	}

	en.now = en.now.Add(90 * time.Minute) // 07:30 local
	if err := en.e.SendDigest(ctx, th); err != nil {
		t.Fatal(err)
	}
	ev := en.rec.take()
	if len(ev) != 1 || ev[0].Kind != notify.KindDigest || ev[0].Level != "crit" {
		t.Fatalf("digest = %+v", ev)
	}
	// Security updates are within their 7-day grace period; critical first.
	if items := ev[0].Items; len(items) != 2 || items[0].Key != "offline" || items[1].Key != "disk" {
		t.Fatalf("digest items = %+v", items)
	}
	if ev[0].Title != "hafleet: 2 open alerts (1 critical)" || ev[0].URL != "https://hafleet.example/alerts" {
		t.Fatalf("digest title/url = %q %q", ev[0].Title, ev[0].URL)
	}

	// Only once per day.
	_ = en.e.SendDigest(ctx, th)
	if ev := en.rec.take(); len(ev) != 0 {
		t.Fatal("digest sent twice")
	}

	// Eight days later the security alert is past its grace period.
	en.now = en.now.Add(8 * 24 * time.Hour)
	en.sync(diskWarn, securityW, offlineCrit)
	_ = en.e.SendDigest(ctx, th)
	ev = en.rec.take()
	if len(ev) != 1 || len(ev[0].Items) != 3 {
		t.Fatalf("digest after grace = %+v", ev)
	}
}

func TestGraceDelaysCritical(t *testing.T) {
	en := newEnv(t)
	sec := securityW
	sec.Level = status.Crit
	en.sync(sec)
	if ev := en.rec.take(); len(ev) != 0 {
		t.Fatalf("notified within grace: %+v", ev)
	}
	en.now = en.now.Add(8 * 24 * time.Hour)
	en.sync(sec)
	if ev := en.rec.take(); len(ev) != 1 {
		t.Fatalf("after grace: %+v", ev)
	}
}

func TestAlertDelay(t *testing.T) {
	en := newEnv(t)
	ctx := context.Background()
	sync := func(checks ...status.Check) {
		t.Helper()
		if err := en.e.Sync(ctx, en.host, checks, status.Defaults); err != nil {
			t.Fatal(err)
		}
	}
	start := en.now

	// A blip shorter than the delay leaves nothing behind.
	sync(diskCrit)
	if got := en.open(); len(got) != 0 {
		t.Fatalf("alert opened at once: %+v", got)
	}
	if p := en.e.Pending("h_1"); !p["disk"].Equal(start) {
		t.Fatalf("pending = %v", p)
	}
	en.now = en.now.Add(15 * time.Minute)
	sync()
	en.now = en.now.Add(time.Hour)
	sync()
	all, _ := en.st.ListAlerts(ctx, store.AlertFilter{ClosedSince: start.Add(-time.Hour)})
	if len(all) != 0 || len(en.e.Pending("h_1")) != 0 || len(en.rec.take()) != 0 {
		t.Fatalf("blip left alerts %+v, pending %v", all, en.e.Pending("h_1"))
	}

	// A problem that lasts opens an alert dated from when it was first
	// seen, and notifies then.
	first := en.now
	sync(diskCrit)
	en.now = en.now.Add(30 * time.Minute)
	sync(diskCrit)
	if len(en.open()) != 0 {
		t.Fatal("opened before the delay")
	}
	en.now = first.Add(time.Hour)
	sync(diskCrit)
	open := en.open()
	if len(open) != 1 || !open[0].OpenedAt.Equal(first) {
		t.Fatalf("open = %+v", open)
	}
	if ev := en.rec.take(); len(ev) != 1 {
		t.Fatalf("events = %+v", ev)
	}
	if len(en.e.Pending("h_1")) != 0 {
		t.Fatal("still pending after opening")
	}

	// Offline has its own thresholds and opens at once.
	sync(diskCrit, offlineCrit)
	if len(en.open()) != 2 {
		t.Fatalf("offline did not open at once: %+v", en.open())
	}
}
