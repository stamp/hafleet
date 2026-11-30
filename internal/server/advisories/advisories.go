// Package advisories fetches published GitHub Security Advisories for the
// Home Assistant Core and Supervisor repositories.
package advisories

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/stamp/hafleet/internal/server/status"
)

// Repos maps a component kind to its GitHub repository.
var Repos = map[string]string{
	"core":       "home-assistant/core",
	"supervisor": "home-assistant/supervisor",
}

// Client fetches advisories.
type Client struct {
	HTTP    *http.Client
	Token   string // optional; raises the GitHub rate limit
	BaseURL string // default https://api.github.com
}

type ghAdvisory struct {
	GHSAID          string `json:"ghsa_id"`
	CVEID           string `json:"cve_id"`
	Summary         string `json:"summary"`
	Severity        string `json:"severity"`
	HTMLURL         string `json:"html_url"`
	State           string `json:"state"`
	WithdrawnAt     string `json:"withdrawn_at"`
	Vulnerabilities []struct {
		VulnerableVersionRange string `json:"vulnerable_version_range"`
		PatchedVersions        string `json:"patched_versions"`
	} `json:"vulnerabilities"`
}

var nextLink = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

// Fetch returns the published advisories of repo ("owner/name").
func (c Client) Fetch(ctx context.Context, repo string) ([]status.Advisory, error) {
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	base := c.BaseURL
	if base == "" {
		base = "https://api.github.com"
	}
	url := base + "/repos/" + repo + "/security-advisories?state=published&per_page=100"
	var out []status.Advisory
	for page := 0; url != "" && page < 20; page++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		req.Header.Set("User-Agent", "hafleet")
		if c.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.Token)
		}
		resp, err := hc.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			resp.Body.Close()
			return nil, fmt.Errorf("%s advisories: status %d: %s", repo, resp.StatusCode, b)
		}
		var list []ghAdvisory
		err = json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&list)
		link := resp.Header.Get("Link")
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("%s advisories: %w", repo, err)
		}
		for _, a := range list {
			if a.WithdrawnAt != "" || (a.State != "" && a.State != "published") {
				continue
			}
			adv := status.Advisory{ID: a.GHSAID, CVE: a.CVEID, Summary: a.Summary, Severity: a.Severity, URL: a.HTMLURL}
			for _, v := range a.Vulnerabilities {
				if v.VulnerableVersionRange != "" {
					adv.Ranges = append(adv.Ranges, v.VulnerableVersionRange)
				}
				if v.PatchedVersions != "" {
					adv.Patched = append(adv.Patched, v.PatchedVersions)
				}
			}
			out = append(out, adv)
		}
		url = ""
		if m := nextLink.FindStringSubmatch(link); m != nil {
			url = m[1]
		}
	}
	return out, nil
}
