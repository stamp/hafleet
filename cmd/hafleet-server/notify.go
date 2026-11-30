package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/stamp/hafleet/internal/server/alerts"
	"github.com/stamp/hafleet/internal/server/dtrack"
	"github.com/stamp/hafleet/internal/server/notify"
	"github.com/stamp/hafleet/internal/version"
)

// notifiersFromEnv builds the notification channels that are configured.
func notifiersFromEnv() (notify.Notifier, []string, error) {
	var m notify.Multi
	if u := os.Getenv("HAFLEET_NTFY_URL"); u != "" {
		m = append(m, notify.Ntfy{URL: u, Token: os.Getenv("HAFLEET_NTFY_TOKEN")})
	}
	if u := os.Getenv("HAFLEET_WEBHOOK_URL"); u != "" {
		m = append(m, notify.Webhook{URL: u, Secret: os.Getenv("HAFLEET_WEBHOOK_SECRET")})
	}
	if h := os.Getenv("HAFLEET_SMTP_HOST"); h != "" {
		var to []string
		for _, a := range strings.Split(os.Getenv("HAFLEET_EMAIL_TO"), ",") {
			if a = strings.TrimSpace(a); a != "" {
				to = append(to, a)
			}
		}
		e := notify.Email{
			Host: h, Port: env("HAFLEET_SMTP_PORT", "587"),
			Username: os.Getenv("HAFLEET_SMTP_USERNAME"), Password: os.Getenv("HAFLEET_SMTP_PASSWORD"),
			From: os.Getenv("HAFLEET_EMAIL_FROM"), To: to,
		}
		if e.From == "" || len(to) == 0 {
			return nil, nil, errors.New("HAFLEET_SMTP_HOST is set: HAFLEET_EMAIL_FROM and HAFLEET_EMAIL_TO are required")
		}
		m = append(m, e)
	}
	if u := os.Getenv("HAFLEET_MQTT_URL"); u != "" {
		discovery, err := strconv.ParseBool(env("HAFLEET_MQTT_DISCOVERY", "true"))
		if err != nil {
			return nil, nil, fmt.Errorf("HAFLEET_MQTT_DISCOVERY: %w", err)
		}
		m = append(m, &notify.MQTT{URL: u, Prefix: env("HAFLEET_MQTT_PREFIX", "hafleet"),
			Discovery: discovery, DiscoveryPrefix: env("HAFLEET_MQTT_DISCOVERY_PREFIX", "homeassistant"),
			Version: version.Version})
	}
	names := make([]string, len(m))
	for i, n := range m {
		names[i] = n.Name()
	}
	if len(m) == 0 {
		return nil, nil, nil
	}
	return m, names, nil
}

func alertConfigFromEnv() (alerts.Config, error) {
	c := alerts.Config{
		PublicURL: strings.TrimRight(os.Getenv("HAFLEET_PUBLIC_URL"), "/"),
		Digest:    env("HAFLEET_DIGEST_TIME", "07:00"),
	}
	if c.Digest == "off" {
		c.Digest = ""
	} else if _, err := time.Parse("15:04", c.Digest); err != nil {
		return c, fmt.Errorf("HAFLEET_DIGEST_TIME must be HH:MM or off: %w", err)
	}
	loc, err := time.LoadLocation(env("HAFLEET_TIMEZONE", "UTC"))
	if err != nil {
		return c, fmt.Errorf("HAFLEET_TIMEZONE: %w", err)
	}
	c.Location = loc
	return c, nil
}

// dtrackFromEnv returns a Dependency-Track client when it is configured.
func dtrackFromEnv() *dtrack.Client {
	u, key := os.Getenv("HAFLEET_DTRACK_URL"), os.Getenv("HAFLEET_DTRACK_API_KEY")
	if u == "" || key == "" {
		return nil
	}
	return &dtrack.Client{URL: u, APIKey: key}
}
