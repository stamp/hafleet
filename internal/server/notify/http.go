package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

var httpClient = &http.Client{Timeout: 15 * time.Second}

func post(ctx context.Context, hc *http.Client, url string, body []byte, hdr map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	for k, v := range hdr {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	if hc == nil {
		hc = httpClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}

// Ntfy publishes to an ntfy topic URL, e.g. https://ntfy.sh/my-topic.
type Ntfy struct {
	URL   string
	Token string // optional access token
	HTTP  *http.Client
}

func (Ntfy) Name() string { return "ntfy" }

func (n Ntfy) Send(ctx context.Context, e Event) error {
	subject, body := PlainText(e)
	priority, tags := "3", "warning"
	switch {
	case e.Kind == KindResolved:
		priority, tags = "2", "white_check_mark"
	case e.Kind == KindDigest:
		priority, tags = "3", "clipboard"
	case e.Level == "crit":
		priority, tags = "5", "rotating_light"
	}
	hdr := map[string]string{
		"Title":    subject,
		"Priority": priority,
		"Tags":     tags,
		"Click":    e.URL,
	}
	if n.Token != "" {
		hdr["Authorization"] = "Bearer " + n.Token
	}
	return post(ctx, n.HTTP, n.URL, []byte(body), hdr)
}

// Webhook posts the event as JSON.
type Webhook struct {
	URL    string
	Secret string // sent as "Authorization: Bearer <secret>" when set
	HTTP   *http.Client
}

func (Webhook) Name() string { return "webhook" }

func (w Webhook) Send(ctx context.Context, e Event) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	hdr := map[string]string{"Content-Type": "application/json", "User-Agent": "hafleet"}
	if w.Secret != "" {
		hdr["Authorization"] = "Bearer " + w.Secret
	}
	return post(ctx, w.HTTP, w.URL, b, hdr)
}
