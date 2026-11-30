package notify

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

// MQTT publishes events to <prefix>/event and a retained state per host to
// <prefix>/hosts/<host id>/state, so Home Assistant (or anything else) can
// subscribe. With Discovery it also publishes Home Assistant MQTT discovery
// configs, so every host shows up as a device with one entity per area. It is a
// minimal MQTT 3.1.1 client that only publishes with QoS 0 and opens a
// connection per publish batch.
type MQTT struct {
	// URL is mqtt://user:pass@host:1883 or mqtts://... (TLS).
	URL      string
	Prefix   string // default "hafleet"
	ClientID string // default "hafleet-server"
	// Discovery publishes Home Assistant discovery configs under
	// DiscoveryPrefix (default "homeassistant").
	Discovery       bool
	DiscoveryPrefix string
	// Version is reported as the origin of discovered entities.
	Version string

	mu   sync.Mutex
	sent map[string]string // retained topic -> last payload, to skip repeats
}

func (*MQTT) Name() string { return "mqtt" }

func (m *MQTT) prefix() string {
	if m.Prefix == "" {
		return "hafleet"
	}
	return strings.TrimSuffix(m.Prefix, "/")
}

func (m *MQTT) Send(ctx context.Context, e Event) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return m.publish(ctx, []mqttMessage{{topic: m.prefix() + "/event", payload: b}})
}

func (m *MQTT) stateTopic(hostID string) string { return m.prefix() + "/hosts/" + hostID + "/state" }

func (m *MQTT) PublishHostState(ctx context.Context, hostID string, s HostState) error {
	var msgs []mqttMessage
	if s.Revoked {
		// Empty retained payloads delete the state and the entities.
		msgs = append(msgs, mqttMessage{topic: m.stateTopic(hostID), retain: true})
		if m.Discovery {
			for _, c := range m.discovery(hostID, s) {
				msgs = append(msgs, mqttMessage{topic: c.topic, retain: true})
			}
		}
	} else {
		b, err := json.Marshal(s)
		if err != nil {
			return err
		}
		if m.Discovery {
			msgs = append(msgs, m.discovery(hostID, s)...)
		}
		msgs = append(msgs, mqttMessage{topic: m.stateTopic(hostID), payload: b, retain: true})
	}
	if m.Discovery {
		// Entities from earlier versions are removed with empty configs.
		for _, old := range []string{"binary_sensor/" + discoveryNode(hostID) + "/problem"} {
			msgs = append(msgs, mqttMessage{topic: m.discoveryPrefix() + "/" + old + "/config", retain: true})
		}
	}
	return m.publishRetained(ctx, msgs)
}

// publishRetained publishes only the retained messages whose payload
// differs from what was last sent, so the frequent host syncs do not
// repeat the same configs and states.
func (m *MQTT) publishRetained(ctx context.Context, msgs []mqttMessage) error {
	m.mu.Lock()
	var todo []mqttMessage
	for _, msg := range msgs {
		if last, ok := m.sent[msg.topic]; ok && last == string(msg.payload) {
			continue
		}
		todo = append(todo, msg)
	}
	m.mu.Unlock()
	if len(todo) == 0 {
		return nil
	}
	if err := m.publish(ctx, todo); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sent == nil {
		m.sent = map[string]string{}
	}
	for _, msg := range todo {
		m.sent[msg.topic] = string(msg.payload)
	}
	return nil
}

func (m *MQTT) discoveryPrefix() string {
	if m.DiscoveryPrefix == "" {
		return "homeassistant"
	}
	return strings.TrimSuffix(m.DiscoveryPrefix, "/")
}

func discoveryNode(hostID string) string { return "hafleet_" + discoverySafe(hostID) }

// areaAttributes builds a json_attributes_template that gives an area's
// entity the area's own alerts, plus site, host and portal link.
func areaAttributes(area string) string {
	return "{% set a = value_json.alerts | selectattr('area', 'eq', '" + area + "') | list %}" +
		"{{ {'name': value_json.name, 'hostname': value_json.hostname, 'tags': value_json.tags, 'url': value_json.get('url', ''), " +
		"'level': value_json.areas.get('" + area + "', 'ok'), " +
		"'problem': (a | rejectattr('silenced') | map(attribute='title') | first) or '', " +
		"'alerts': a} | tojson }}"
}

// discovery returns the Home Assistant discovery configs for a host: the
// status level with every open alert as attributes, the number of active
// alerts, last seen, and one sensor per area (online, updates, backup,
// health) with that area's alerts as attributes.
func (m *MQTT) discovery(hostID string, s HostState) []mqttMessage {
	node := discoveryNode(hostID)
	name := s.Name
	if name == "" {
		name = s.Hostname
	}
	model := "Linux host"
	if s.Kind == "haos" {
		model = "Home Assistant OS"
	}
	device := map[string]any{
		"identifiers":  []string{node},
		"name":         name,
		"manufacturer": "hafleet",
		"model":        model,
	}
	if s.AgentVersion != "" {
		device["sw_version"] = s.AgentVersion
	}
	if strings.HasPrefix(s.URL, "http://") || strings.HasPrefix(s.URL, "https://") {
		device["configuration_url"] = s.URL
	}
	origin := map[string]any{"name": "hafleet", "support_url": "https://github.com/stamp/hafleet"}
	if m.Version != "" {
		origin["sw_version"] = m.Version
	}
	area := func(a string) string {
		return "{{ 'ON' if value_json.areas.get('" + a + "', 'ok') in ['warn', 'crit'] else 'OFF' }}"
	}
	entities := []struct {
		component, object string
		cfg               map[string]any
	}{
		{"sensor", "status", map[string]any{
			"name": "Status", "device_class": "enum", "options": []string{"ok", "info", "warn", "crit"},
			"value_template": "{{ value_json.level }}", "icon": "mdi:list-status",
			"json_attributes_topic": m.stateTopic(hostID),
		}},
		{"sensor", "active_alerts", map[string]any{
			"name": "Active alerts", "state_class": "measurement",
			"value_template": "{{ value_json.active_alerts }}", "icon": "mdi:alert-outline",
		}},
		{"sensor", "last_seen", map[string]any{
			"name": "Last seen", "device_class": "timestamp", "entity_category": "diagnostic",
			"value_template": "{{ value_json.last_seen if value_json.last_seen is defined else None }}",
		}},
		{"binary_sensor", "online", map[string]any{
			"name": "Online", "device_class": "connectivity",
			"value_template":        "{{ 'OFF' if value_json.areas.get('online', 'ok') in ['warn', 'crit'] else 'ON' }}",
			"json_attributes_topic": m.stateTopic(hostID), "json_attributes_template": areaAttributes("online"),
		}},
		{"binary_sensor", "updates", map[string]any{"name": "Updates", "device_class": "problem", "value_template": area("updates"),
			"json_attributes_topic": m.stateTopic(hostID), "json_attributes_template": areaAttributes("updates")}},
		{"binary_sensor", "backup", map[string]any{"name": "Backup", "device_class": "problem", "value_template": area("backup"),
			"json_attributes_topic": m.stateTopic(hostID), "json_attributes_template": areaAttributes("backup")}},
		{"binary_sensor", "health", map[string]any{"name": "Health", "device_class": "problem", "value_template": area("health"),
			"json_attributes_topic": m.stateTopic(hostID), "json_attributes_template": areaAttributes("health")}},
	}
	out := make([]mqttMessage, 0, len(entities))
	for _, e := range entities {
		e.cfg["unique_id"] = node + "_" + e.object
		e.cfg["state_topic"] = m.stateTopic(hostID)
		e.cfg["device"] = device
		e.cfg["origin"] = origin
		b, _ := json.Marshal(e.cfg)
		out = append(out, mqttMessage{
			topic:   m.discoveryPrefix() + "/" + e.component + "/" + node + "/" + e.object + "/config",
			payload: b, retain: true,
		})
	}
	return out
}

// discoverySafe keeps the characters Home Assistant allows in node ids.
func discoverySafe(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, s)
}

type mqttMessage struct {
	topic   string
	payload []byte
	retain  bool
}

func (m *MQTT) publish(ctx context.Context, msgs []mqttMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	u, err := url.Parse(m.URL)
	if err != nil {
		return fmt.Errorf("mqtt url: %w", err)
	}
	host := u.Host
	d := net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	switch u.Scheme {
	case "mqtt", "tcp":
		if u.Port() == "" {
			host = net.JoinHostPort(u.Hostname(), "1883")
		}
		conn, err = d.DialContext(ctx, "tcp", host)
	case "mqtts", "ssl", "tls":
		if u.Port() == "" {
			host = net.JoinHostPort(u.Hostname(), "8883")
		}
		conn, err = tls.DialWithDialer(&d, "tcp", host, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
	default:
		return fmt.Errorf("mqtt: unsupported scheme %q", u.Scheme)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	user := ""
	pass, hasPass := "", false
	if u.User != nil {
		user = u.User.Username()
		pass, hasPass = u.User.Password()
	}
	clientID := m.ClientID
	if clientID == "" {
		clientID = "hafleet-server"
	}
	w := bufio.NewWriter(conn)
	if _, err := w.Write(connectPacket(clientID, user, pass, hasPass)); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}
	var ack [4]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil {
		return fmt.Errorf("mqtt connack: %w", err)
	}
	if ack[0] != 0x20 || ack[1] != 0x02 {
		return errors.New("mqtt: unexpected reply to CONNECT")
	}
	if ack[3] != 0 {
		return fmt.Errorf("mqtt: connection refused (code %d)", ack[3])
	}
	for _, msg := range msgs {
		if _, err := w.Write(publishPacket(msg)); err != nil {
			return err
		}
	}
	if _, err := w.Write([]byte{0xE0, 0x00}); err != nil { // DISCONNECT
		return err
	}
	return w.Flush()
}

// maxField is the longest string MQTT can encode (16-bit length).
const maxField = 0xFFFF

func mqttString(s string) []byte {
	if len(s) > maxField {
		s = s[:maxField]
	}
	n := uint16(len(s)) //nolint:gosec // G115: bounded by maxField above
	return append([]byte{byte(n >> 8), byte(n & 0xFF)}, s...)
}

func remainingLength(n int) []byte {
	var out []byte
	for {
		b := byte(n % 128) //nolint:gosec // G115: always < 128
		n /= 128
		if n > 0 {
			b |= 0x80
		}
		out = append(out, b)
		if n == 0 {
			return out
		}
	}
}

func connectPacket(clientID, user, pass string, hasPass bool) []byte {
	var flags byte = 0x02 // clean session
	payload := mqttString(clientID)
	if user != "" {
		flags |= 0x80
		payload = append(payload, mqttString(user)...)
		if hasPass {
			flags |= 0x40
			payload = append(payload, mqttString(pass)...)
		}
	}
	vh := append(mqttString("MQTT"), 0x04, flags, 0x00, 0x1E) // level 4, keepalive 30s
	body := append(vh, payload...)
	return append(append([]byte{0x10}, remainingLength(len(body))...), body...)
}

func publishPacket(m mqttMessage) []byte {
	var header byte = 0x30
	if m.retain {
		header |= 0x01
	}
	body := append(mqttString(m.topic), m.payload...)
	return append(append([]byte{header}, remainingLength(len(body))...), body...)
}
