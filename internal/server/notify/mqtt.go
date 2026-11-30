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
// subscribe. It is a minimal MQTT 3.1.1 client that only publishes with
// QoS 0 and opens a connection per publish batch.
type MQTT struct {
	// URL is mqtt://user:pass@host:1883 or mqtts://... (TLS).
	URL      string
	Prefix   string // default "hafleet"
	ClientID string // default "hafleet-server"

	mu sync.Mutex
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

func (m *MQTT) PublishHostState(ctx context.Context, hostID string, s HostState) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return m.publish(ctx, []mqttMessage{{topic: m.prefix() + "/hosts/" + hostID + "/state", payload: b, retain: true}})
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
