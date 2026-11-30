// Package dtrack is a small client for the Dependency-Track REST API:
// upload CycloneDX SBOMs into projects and read their findings.
package dtrack

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrNotFound is returned when a project does not exist (yet).
var ErrNotFound = errors.New("project not found")

// Client talks to a Dependency-Track API server.
type Client struct {
	URL    string // e.g. http://dtrack-api:8080
	APIKey string // needs BOM_UPLOAD, PROJECT_CREATION_UPLOAD, VIEW_PORTFOLIO, VIEW_VULNERABILITY
	HTTP   *http.Client
}

// Finding is a vulnerability in a component of a project.
type Finding struct {
	Component struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
	} `json:"component"`
	Vulnerability struct {
		VulnID   string   `json:"vulnId"`
		Source   string   `json:"source"`
		Severity string   `json:"severity"`
		CVSSv3   *float64 `json:"cvssV3BaseScore"`
		CVSSv2   *float64 `json:"cvssV2BaseScore"`
	} `json:"vulnerability"`
	Analysis struct {
		Suppressed bool   `json:"isSuppressed"`
		State      string `json:"state"`
	} `json:"analysis"`
}

// Score returns the best available CVSS base score.
func (f Finding) Score() float64 {
	if f.Vulnerability.CVSSv3 != nil {
		return *f.Vulnerability.CVSSv3
	}
	if f.Vulnerability.CVSSv2 != nil {
		return *f.Vulnerability.CVSSv2
	}
	return 0
}

func (c Client) do(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.URL, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("X-Api-Key", c.APIKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 2 * time.Minute}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return ErrNotFound
	}
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("dependency-track %s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(out)
}

// UploadBOM uploads a CycloneDX SBOM into project name/version, creating
// the project if needed. Processing happens asynchronously on the server.
func (c Client) UploadBOM(ctx context.Context, name, version string, bom []byte) error {
	return c.do(ctx, http.MethodPut, "/api/v1/bom", map[string]any{
		"projectName":    name,
		"projectVersion": version,
		"autoCreate":     true,
		"bom":            base64.StdEncoding.EncodeToString(bom),
	}, nil)
}

// ProjectUUID looks up a project.
func (c Client) ProjectUUID(ctx context.Context, name, version string) (string, error) {
	var p struct {
		UUID string `json:"uuid"`
	}
	q := url.Values{"name": {name}, "version": {version}}
	if err := c.do(ctx, http.MethodGet, "/api/v1/project/lookup?"+q.Encode(), nil, &p); err != nil {
		return "", err
	}
	return p.UUID, nil
}

// Findings returns the unsuppressed findings of a project.
func (c Client) Findings(ctx context.Context, uuid string) ([]Finding, error) {
	var out []Finding
	if err := c.do(ctx, http.MethodGet, "/api/v1/finding/project/"+url.PathEscape(uuid)+"?suppressed=false", nil, &out); err != nil {
		return nil, err
	}
	kept := out[:0]
	for _, f := range out {
		if !f.Analysis.Suppressed && f.Analysis.State != "NOT_AFFECTED" && f.Analysis.State != "FALSE_POSITIVE" {
			kept = append(kept, f)
		}
	}
	return kept, nil
}
