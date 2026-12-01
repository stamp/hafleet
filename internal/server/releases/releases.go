// Package releases fetches the latest stable Home Assistant versions from
// the same feed the Supervisor uses.
package releases

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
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
	r := status.Releases{Core: f.HomeAssistant["default"], Supervisor: f.Supervisor, OSBoards: f.HassOS}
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

// DefaultGitHubAPI is where releases of unofficial Home Assistant OS
// builds are looked up.
const DefaultGitHubAPI = "https://api.github.com"

// FetchForks returns the latest release of each known unofficial Home
// Assistant OS build, keyed by repository. Tags such as "18.0+20260625"
// become "18.0". Repositories that fail are left out and reported in the
// error.
func FetchForks(ctx context.Context, hc *http.Client, apiURL string) (map[string]string, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	if apiURL == "" {
		apiURL = DefaultGitHubAPI
	}
	out := map[string]string{}
	var errs []error
	for _, repo := range status.OSForkRepos() {
		v, err := latestRelease(ctx, hc, strings.TrimRight(apiURL, "/")+"/repos/"+repo+"/releases/latest")
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", repo, err))
			continue
		}
		out[repo] = v
	}
	return out, errors.Join(errs...)
}

func latestRelease(ctx context.Context, hc *http.Client, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "hafleet")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}
	var rel struct {
		Tag string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel); err != nil {
		return "", err
	}
	v, _, _ := strings.Cut(strings.TrimPrefix(rel.Tag, "v"), "+")
	if v == "" {
		return "", errors.New("no tag")
	}
	return v, nil
}
