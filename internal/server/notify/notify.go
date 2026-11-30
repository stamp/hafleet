// Package notify sends alert notifications to ntfy, webhooks, e-mail and
// MQTT.
package notify

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Event kinds.
const (
	KindOpened    = "opened"    // a critical alert opened (or a delayed one became due)
	KindEscalated = "escalated" // an alert became critical
	KindResolved  = "resolved"  // a notified alert closed
	KindDigest    = "digest"    // daily summary
	KindTest      = "test"
)

// Item is one alert in an event.
type Item struct {
	AlertID  int64     `json:"alert_id"`
	Host     string    `json:"host"` // display name
	Hostname string    `json:"hostname"`
	HostID   string    `json:"host_id"`
	Tags     []string  `json:"tags,omitempty"`
	Key      string    `json:"key"`
	Level    string    `json:"level"` // info, warn, crit
	Title    string    `json:"title"`
	Detail   string    `json:"detail,omitempty"`
	OpenedAt time.Time `json:"opened_at"`
	URL      string    `json:"url,omitempty"`
}

// Event is something to tell the operator about.
type Event struct {
	Kind  string    `json:"kind"`
	Level string    `json:"level"`
	Title string    `json:"title"`
	Body  string    `json:"body"`
	URL   string    `json:"url,omitempty"`
	Time  time.Time `json:"time"`
	Items []Item    `json:"items"`
}

// Notifier delivers events to one channel.
type Notifier interface {
	Name() string
	Send(ctx context.Context, e Event) error
}

// StatePublisher is implemented by channels that can keep a retained
// per-host state (MQTT), for dashboards such as Home Assistant.
type StatePublisher interface {
	PublishHostState(ctx context.Context, hostID string, state HostState) error
}

// HostState is the retained per-host summary. Level, Problem, Active and
// Areas only count alerts that are not acknowledged or snoozed; Alerts lists
// every open alert.
type HostState struct {
	HostID       string            `json:"host_id"`
	Name         string            `json:"name"`
	Hostname     string            `json:"hostname"`
	Tags         []string          `json:"tags"`
	Kind         string            `json:"kind"`
	AgentVersion string            `json:"agent_version,omitempty"`
	Level        string            `json:"level"`
	Problem      string            `json:"problem"`
	OpenAlerts   int               `json:"open_alerts"`
	ActiveAlerts int               `json:"active_alerts"`
	Areas        map[string]string `json:"areas"`
	Alerts       []AlertState      `json:"alerts"`
	LastSeen     *time.Time        `json:"last_seen,omitempty"`
	URL          string            `json:"url,omitempty"`
	// Revoked removes the host's retained state and discovery entities.
	Revoked bool `json:"-"`
}

// AlertState is one open alert in a HostState.
type AlertState struct {
	ID       int64     `json:"id"`
	Key      string    `json:"key"`
	Area     string    `json:"area"`
	Level    string    `json:"level"`
	Title    string    `json:"title"`
	Detail   string    `json:"detail,omitempty"`
	OpenedAt time.Time `json:"opened_at"`
	Silenced bool      `json:"silenced"`
}

// Multi sends to every channel and joins the errors.
type Multi []Notifier

func (m Multi) Name() string {
	names := make([]string, len(m))
	for i, n := range m {
		names[i] = n.Name()
	}
	return strings.Join(names, ",")
}

func (m Multi) Send(ctx context.Context, e Event) error {
	var errs []error
	for _, n := range m {
		if err := n.Send(ctx, e); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n.Name(), err))
		}
	}
	return errors.Join(errs...)
}

func (m Multi) PublishHostState(ctx context.Context, hostID string, s HostState) error {
	var errs []error
	for _, n := range m {
		if p, ok := n.(StatePublisher); ok {
			if err := p.PublishHostState(ctx, hostID, s); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", n.Name(), err))
			}
		}
	}
	return errors.Join(errs...)
}

// PlainText renders an event as a subject line and body for text channels.
func PlainText(e Event) (subject, body string) {
	var b strings.Builder
	if e.Body != "" {
		b.WriteString(e.Body)
		b.WriteString("\n")
	}
	for _, it := range e.Items {
		if len(e.Items) > 1 || e.Kind == KindDigest {
			fmt.Fprintf(&b, "\n[%s] %s: %s", strings.ToUpper(it.Level), it.Host, it.Title)
		} else {
			fmt.Fprintf(&b, "\n%s", it.Host)
			if it.Hostname != "" && it.Hostname != it.Host {
				fmt.Fprintf(&b, " (%s)", it.Hostname)
			}
			if it.Detail != "" {
				fmt.Fprintf(&b, "\n%s", it.Detail)
			}
		}
		if it.URL != "" {
			fmt.Fprintf(&b, "\n%s", it.URL)
		}
		if len(e.Items) > 1 {
			b.WriteString("\n")
		}
	}
	return e.Title, strings.TrimSpace(b.String())
}
