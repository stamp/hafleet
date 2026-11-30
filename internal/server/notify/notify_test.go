package notify

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func sampleEvent() Event {
	return Event{
		Kind: KindOpened, Level: "crit", Title: "Backup ha-backup is 30h old", URL: "https://hafleet.example/hosts/h_1",
		Time: time.Date(2026, 11, 30, 6, 0, 0, 0, time.UTC),
		Items: []Item{{AlertID: 7, Host: "ha-familjen", HostID: "h_1", Site: "Familjen", Key: "backup-old:ha-backup", Level: "crit",
			Title: "Backup ha-backup is 30h old", Detail: "Last success 2026-11-29 00:00", URL: "https://hafleet.example/hosts/h_1"}},
	}
}

func TestNtfy(t *testing.T) {
	var got *http.Request
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		b, _ := io.ReadAll(r.Body)
		body = string(b)
	}))
	defer srv.Close()

	if err := (Ntfy{URL: srv.URL + "/hafleet", Token: "tk"}).Send(context.Background(), sampleEvent()); err != nil {
		t.Fatal(err)
	}
	if got.URL.Path != "/hafleet" || got.Header.Get("Priority") != "5" || got.Header.Get("Tags") != "rotating_light" ||
		got.Header.Get("Authorization") != "Bearer tk" || got.Header.Get("Click") != "https://hafleet.example/hosts/h_1" ||
		got.Header.Get("Title") != "Backup ha-backup is 30h old" {
		t.Fatalf("headers = %v", got.Header)
	}
	if !strings.Contains(body, "Familjen · ha-familjen") || !strings.Contains(body, "Last success") {
		t.Fatalf("body = %q", body)
	}

	resolved := sampleEvent()
	resolved.Kind = KindResolved
	_ = (Ntfy{URL: srv.URL}).Send(context.Background(), resolved)
	if got.Header.Get("Priority") != "2" || got.Header.Get("Authorization") != "" {
		t.Fatalf("resolved headers = %v", got.Header)
	}
}

func TestWebhookAndErrors(t *testing.T) {
	var ev Event
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	if err := (Webhook{URL: srv.URL, Secret: "s"}).Send(context.Background(), sampleEvent()); err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer s" || ev.Kind != KindOpened || len(ev.Items) != 1 || ev.Items[0].AlertID != 7 {
		t.Fatalf("webhook got %q %+v", auth, ev)
	}

	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	defer failing.Close()
	m := Multi{Webhook{URL: srv.URL}, Ntfy{URL: failing.URL}}
	err := m.Send(context.Background(), sampleEvent())
	if err == nil || !strings.Contains(err.Error(), "ntfy: status 403") {
		t.Fatalf("multi error = %v", err)
	}
	if m.Name() != "webhook,ntfy" {
		t.Fatalf("name = %q", m.Name())
	}
}

func TestPlainTextDigest(t *testing.T) {
	e := Event{Kind: KindDigest, Title: "hafleet: 2 open alerts", Body: "Daily summary", Items: []Item{
		{Host: "a", Site: "S", Level: "crit", Title: "Agent silent"},
		{Host: "b", Site: "S", Level: "warn", Title: "Low disk"},
	}}
	subj, body := PlainText(e)
	if subj != "hafleet: 2 open alerts" || !strings.Contains(body, "[CRIT] S · a: Agent silent") || !strings.Contains(body, "[WARN] S · b: Low disk") {
		t.Fatalf("plain text:\n%s", body)
	}
}

// fakeSMTP is a minimal SMTP server without TLS or auth.
func fakeSMTP(t *testing.T) (addr string, msgs chan string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	msgs = make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		reply := func(s string) { c.Write([]byte(s + "\r\n")) }
		reply("220 fake ESMTP")
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					msgs <- data.String()
					reply("250 queued")
					continue
				}
				data.WriteString(line)
				continue
			}
			cmd := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
				reply("250 fake")
			case strings.HasPrefix(cmd, "MAIL"), strings.HasPrefix(cmd, "RCPT"):
				reply("250 ok")
			case cmd == "DATA":
				inData = true
				reply("354 go")
			case cmd == "QUIT":
				reply("221 bye")
				return
			default:
				reply("502 unknown")
			}
		}
	}()
	return ln.Addr().String(), msgs
}

func TestEmail(t *testing.T) {
	addr, msgs := fakeSMTP(t)
	host, port, _ := net.SplitHostPort(addr)
	m := Email{Host: host, Port: port, From: "hafleet@example.se", To: []string{"stamp@example.se"}}
	if err := m.Send(context.Background(), sampleEvent()); err != nil {
		t.Fatal(err)
	}
	msg := <-msgs
	for _, want := range []string{"From: hafleet@example.se", "To: stamp@example.se", "Subject: [hafleet CRITICAL] Backup ha-backup is 30h old", "Familjen · ha-familjen"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message missing %q:\n%s", want, msg)
		}
	}
	if err := (Email{}).Send(context.Background(), sampleEvent()); err == nil {
		t.Fatal("empty config accepted")
	}
}

// fakeBroker accepts one MQTT connection and records publishes.
type published struct {
	topic   string
	payload string
	retain  bool
}

func fakeBroker(t *testing.T, refuse byte) (url string, got func() ([]published, string)) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var pubs []published
	var connectInfo string
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		readPacket := func() (byte, []byte, error) {
			h, err := r.ReadByte()
			if err != nil {
				return 0, nil, err
			}
			n, mult := 0, 1
			for {
				b, err := r.ReadByte()
				if err != nil {
					return 0, nil, err
				}
				n += int(b&0x7f) * mult
				mult *= 128
				if b&0x80 == 0 {
					break
				}
			}
			body := make([]byte, n)
			_, err = io.ReadFull(r, body)
			return h, body, err
		}
		h, body, err := readPacket()
		if err != nil || h != 0x10 {
			return
		}
		mu.Lock()
		connectInfo = string(body)
		mu.Unlock()
		c.Write([]byte{0x20, 0x02, 0x00, refuse})
		for {
			h, body, err := readPacket()
			if err != nil || h == 0xE0 {
				return
			}
			if h&0xF0 == 0x30 {
				tl := int(body[0])<<8 | int(body[1])
				mu.Lock()
				pubs = append(pubs, published{topic: string(body[2 : 2+tl]), payload: string(body[2+tl:]), retain: h&0x01 == 1})
				mu.Unlock()
			}
		}
	}()
	return "mqtt://user:secret@" + ln.Addr().String(), func() ([]published, string) {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		mu.Lock()
		defer mu.Unlock()
		return pubs, connectInfo
	}
}

func TestMQTT(t *testing.T) {
	url, got := fakeBroker(t, 0)
	m := &MQTT{URL: url, Prefix: "hafleet"}
	if err := m.PublishHostState(context.Background(), "h_1", HostState{Host: "ha-familjen", Level: "crit", OpenAlerts: 2}); err != nil {
		t.Fatal(err)
	}
	pubs, connect := got()
	if !strings.Contains(connect, "user") || !strings.Contains(connect, "secret") || !strings.Contains(connect, "hafleet-server") {
		t.Fatalf("connect = %q", connect)
	}
	if len(pubs) != 1 || pubs[0].topic != "hafleet/hosts/h_1/state" || !pubs[0].retain || !strings.Contains(pubs[0].payload, `"open_alerts":2`) {
		t.Fatalf("publishes = %+v", pubs)
	}

	url2, got2 := fakeBroker(t, 0)
	m2 := &MQTT{URL: url2}
	if err := m2.Send(context.Background(), sampleEvent()); err != nil {
		t.Fatal(err)
	}
	pubs, _ = got2()
	if len(pubs) != 1 || pubs[0].topic != "hafleet/event" || pubs[0].retain {
		t.Fatalf("event publish = %+v", pubs)
	}

	url3, _ := fakeBroker(t, 5)
	if err := (&MQTT{URL: url3}).Send(context.Background(), sampleEvent()); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("refused connection: %v", err)
	}
}

func TestRemainingLength(t *testing.T) {
	cases := map[int][]byte{0: {0}, 127: {0x7f}, 128: {0x80, 0x01}, 16383: {0xff, 0x7f}, 2097151: {0xff, 0xff, 0x7f}}
	for n, want := range cases {
		if got := remainingLength(n); string(got) != string(want) {
			t.Errorf("remainingLength(%d) = %x, want %x", n, got, want)
		}
	}
}

func TestMQTTDiscovery(t *testing.T) {
	url, got := fakeBroker(t, 0)
	m := &MQTT{URL: url, Discovery: true, Version: "1.0"}
	seen := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	st := HostState{HostID: "h_1", Host: "homeassistant", Site: "Familjen", Kind: "haos", AgentVersion: "0.3.0",
		Level: "warn", Problem: "Low disk space", OpenAlerts: 1, ActiveAlerts: 1, LastSeen: &seen,
		Areas:  map[string]string{"online": "ok", "updates": "ok", "backup": "ok", "health": "warn"},
		Alerts: []AlertState{{ID: 7, Key: "disk", Area: "health", Level: "warn", Title: "Low disk space", OpenedAt: seen}},
		URL:    "https://hafleet.example/hosts/h_1"}
	if err := m.PublishHostState(context.Background(), "h_1", st); err != nil {
		t.Fatal(err)
	}
	pubs, _ := got()
	byTopic := map[string]published{}
	for _, p := range pubs {
		if !p.retain {
			t.Errorf("%s not retained", p.topic)
		}
		byTopic[p.topic] = p
	}
	if len(pubs) != 9 {
		t.Fatalf("published %d messages: %+v", len(pubs), pubs)
	}
	// The overall Problem entity of earlier versions is removed.
	if p, ok := byTopic["homeassistant/binary_sensor/hafleet_h_1/problem/config"]; !ok || p.payload != "" {
		t.Fatalf("old problem entity not removed: %+v", p)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(byTopic["homeassistant/binary_sensor/hafleet_h_1/backup/config"].payload), &cfg); err != nil {
		t.Fatal(err)
	}
	dev, _ := cfg["device"].(map[string]any)
	if cfg["unique_id"] != "hafleet_h_1_backup" || cfg["device_class"] != "problem" ||
		cfg["state_topic"] != "hafleet/hosts/h_1/state" || cfg["json_attributes_topic"] != "hafleet/hosts/h_1/state" ||
		!strings.Contains(cfg["json_attributes_template"].(string), "selectattr('area', 'eq', 'backup')") ||
		dev["name"] != "Familjen (homeassistant)" || dev["model"] != "Home Assistant OS" || dev["configuration_url"] != "https://hafleet.example/hosts/h_1" {
		t.Fatalf("backup config = %v", cfg)
	}
	var status map[string]any
	_ = json.Unmarshal([]byte(byTopic["homeassistant/sensor/hafleet_h_1/status/config"].payload), &status)
	if status["json_attributes_topic"] != "hafleet/hosts/h_1/state" || status["json_attributes_template"] != nil {
		t.Fatalf("status config = %v", status)
	}
	for _, obj := range []string{"sensor/hafleet_h_1/status", "sensor/hafleet_h_1/active_alerts", "sensor/hafleet_h_1/last_seen",
		"binary_sensor/hafleet_h_1/online", "binary_sensor/hafleet_h_1/updates", "binary_sensor/hafleet_h_1/backup", "binary_sensor/hafleet_h_1/health"} {
		if _, ok := byTopic["homeassistant/"+obj+"/config"]; !ok {
			t.Errorf("missing %s", obj)
		}
	}
	if s := byTopic["hafleet/hosts/h_1/state"].payload; !strings.Contains(s, `"active_alerts":1`) || !strings.Contains(s, `"title":"Low disk space"`) {
		t.Fatalf("state = %s", s)
	}

	// The same state again is not republished (no connection is made).
	start := time.Now()
	if err := m.PublishHostState(context.Background(), "h_1", st); err != nil || time.Since(start) > time.Second {
		t.Fatalf("repeat publish: %v after %s", err, time.Since(start))
	}

	// Revoking removes the state and every entity with empty payloads.
	url2, got2 := fakeBroker(t, 0)
	m.URL = url2
	st.Revoked = true
	if err := m.PublishHostState(context.Background(), "h_1", st); err != nil {
		t.Fatal(err)
	}
	pubs, _ = got2()
	if len(pubs) != 8 { // state and seven entities; the old problem config was already cleared
		t.Fatalf("revoke published %d: %+v", len(pubs), pubs)
	}
	for _, p := range pubs {
		if p.payload != "" || !p.retain {
			t.Errorf("revoke %s: %q retain=%v", p.topic, p.payload, p.retain)
		}
	}
}
