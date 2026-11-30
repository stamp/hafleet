// Package releases fetches the latest stable Home Assistant versions from
// the same feed the Supervisor uses.
package releases

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/stamp/hafleet/internal/server/status"
)

// DefaultURL is the stable channel feed.
const DefaultURL = "https://version.home-assistant.io/stable.json"

type feed struct {
	Supervisor    string            `json:"supervisor"`
	HomeAssistant map[string]string `json:"homeassistant"`
	HassOS        map[string]string `json:"hassos"`
}

// Fetch downloads and parses the feed.
func Fetch(ctx context.Context, hc *http.Client, url string) (status.Releases, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	if url == "" {
		url = DefaultURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return status.Releases{}, err
	}
	req.Header.Set("User-Agent", "hafleet")
	resp, err := hc.Do(req)
	if err != nil {
		return status.Releases{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return status.Releases{}, fmt.Errorf("release feed: status %d", resp.StatusCode)
	}
	var f feed
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&f); err != nil {
		return status.Releases{}, fmt.Errorf("release feed: %w", err)
	}
	r := status.Releases{Core: f.HomeAssistant["default"], Supervisor: f.Supervisor}
	// HAOS versions are per board; they normally share one version.
	for _, v := range f.HassOS {
		if r.OS == "" || status.CompareDotted(v, r.OS) > 0 {
			r.OS = v
		}
	}
	if r.Core == "" {
		return r, fmt.Errorf("release feed: no homeassistant.default version")
	}
	return r, nil
}
