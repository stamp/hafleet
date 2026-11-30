package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stamp/hafleet/internal/report"
	"github.com/stamp/hafleet/internal/server/dtrack"
)

// fakeDT keeps uploaded projects in memory and returns canned findings.
type fakeDT struct {
	mu      sync.Mutex
	uploads map[string]string // name@version -> bom
}

func (f *fakeDT) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/bom":
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			bom, _ := base64.StdEncoding.DecodeString(body["bom"].(string))
			f.uploads[body["projectName"].(string)+"@"+body["projectVersion"].(string)] = string(bom)
			w.Write([]byte(`{"token":"x"}`))
		case r.URL.Path == "/api/v1/project/lookup":
			key := r.URL.Query().Get("name") + "@" + r.URL.Query().Get("version")
			if _, ok := f.uploads[key]; !ok {
				http.NotFound(w, r)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"uuid": key})
		case strings.HasPrefix(r.URL.Path, "/api/v1/finding/project/"):
			key := strings.TrimPrefix(r.URL.Path, "/api/v1/finding/project/")
			if strings.HasPrefix(key, "hafleet/host/") {
				w.Write([]byte(`[{"component":{"name":"openssl","version":"3.0.13"},"vulnerability":{"vulnId":"CVE-2026-1","source":"NVD","severity":"CRITICAL","cvssV3BaseScore":9.8},"analysis":{}}]`))
				return
			}
			w.Write([]byte(`[{"component":{"name":"zlib","version":"1.3"},"vulnerability":{"vulnId":"CVE-2026-2","source":"NVD","severity":"HIGH","cvssV3BaseScore":7.5},"analysis":{}}]`))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	})
}

func fakeSyft(t *testing.T) string {
	path := filepath.Join(t.TempDir(), "syft")
	script := "#!/bin/sh\necho '{\"bomFormat\":\"CycloneDX\",\"metadata\":{\"component\":{\"name\":\"'\"$1\"'\"}}}'\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestVulnerabilityPipeline(t *testing.T) {
	dt := &fakeDT{uploads: map[string]string{}}
	dtSrv := httptest.NewServer(dt.handler(t))
	defer dtSrv.Close()

	f := newFleet(t)
	f.s.cfg.DTrack = &dtrack.Client{URL: dtSrv.URL, APIKey: "k"}
	f.s.cfg.Syft = fakeSyft(t)
	rep := lowDisk(50)
	rep.Components = []report.Component{
		{Type: report.ComponentContainer, Name: "mosquitto", Image: "eclipse-mosquitto:2", Digest: "sha256:abc", Extra: map[string]string{"state": "running"}},
		{Type: report.ComponentContainer, Name: "stopped", Image: "busybox", Digest: "sha256:def", Extra: map[string]string{"state": "exited"}},
		// Not in the registry allowlist: never scanned.
		{Type: report.ComponentContainer, Name: "internal", Image: "dtrack-api:8080/x:1", Digest: "sha256:999", Extra: map[string]string{"state": "running"}},
		{Type: report.ComponentHACore, Name: "core", Installed: "2026.11.2", Image: "ghcr.io/home-assistant/qemux86-64-homeassistant:2026.11.2"},
	}
	h := f.host(rep, f.now)

	// The agent uploads its host SBOM.
	f.s.cfg.Interval = DefaultInterval
	body := []byte(`{"bomFormat":"CycloneDX","components":[]}`)
	resp := signedPost(t, f, "/api/v1/sbom", h.ID, body)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("sbom upload: %d", resp.StatusCode)
	}
	if resp := signedPost(t, f, "/api/v1/sbom", h.ID, []byte(`{"bomFormat":"SPDX"}`)); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong format: %d", resp.StatusCode)
	}

	ctx := context.Background()
	if err := f.s.RefreshVulns(ctx); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{
		"hafleet/host/h_1@current",
		"hafleet/image/docker.io/library/eclipse-mosquitto@sha256:abc",
		"hafleet/image/ghcr.io/home-assistant/qemux86-64-homeassistant@2026.11.2",
	} {
		if _, ok := dt.uploads[k]; !ok {
			t.Errorf("project %s not uploaded; have %v", k, keysOf(dt.uploads))
		}
	}
	if len(dt.uploads) != 3 {
		t.Fatalf("uploads = %v", keysOf(dt.uploads))
	}
	if !strings.Contains(dt.uploads["hafleet/image/docker.io/library/eclipse-mosquitto@sha256:abc"], "registry:docker.io/library/eclipse-mosquitto@sha256:abc") {
		t.Fatalf("syft was not given the digest reference: %s", dt.uploads["hafleet/image/docker.io/library/eclipse-mosquitto@sha256:abc"])
	}

	row := f.s.evaluate(ctx, h)
	if len(row.Vulns) != 3 || row.Vulns[0].ID != "CVE-2026-1" || row.Vulns[0].Where != "host" {
		t.Fatalf("vulns = %+v", row.Vulns)
	}
	got := map[string]bool{}
	for _, c := range row.Status.Checks {
		got[c.Key] = true
	}
	if !got["vulns-critical"] || !got["vulns-high"] {
		t.Fatalf("checks = %+v", row.Status.Checks)
	}

	// The portal shows the findings.
	c := client(t)
	resp, _ = c.PostForm(f.srv.URL+"/login", url.Values{"token": {adminToken}})
	resp.Body.Close()
	_, page := get(t, c, f.srv.URL+"/vulnerabilities")
	if !strings.Contains(page, "CVE-2026-1") || !strings.Contains(page, "eclipse-mosquitto:2") || !strings.Contains(page, "nvd.nist.gov/vuln/detail/CVE-2026-1") {
		t.Fatalf("vulnerabilities page:\n%s", page)
	}
	_, hostPage := get(t, c, f.srv.URL+"/hosts/h_1")
	if !strings.Contains(hostPage, "Vulnerabilities (3)") {
		t.Fatal("host page lacks vulnerabilities")
	}

	// A second run does not rescan images.
	before := len(dt.uploads)
	delete(dt.uploads, "hafleet/image/docker.io/library/eclipse-mosquitto@sha256:abc")
	if err := f.s.RefreshVulns(ctx); err != nil {
		t.Fatal(err)
	}
	if len(dt.uploads) != before-1 {
		t.Fatal("image scanned again")
	}
}

func TestSBOMDisabled(t *testing.T) {
	f := newFleet(t)
	h := f.host(lowDisk(50), f.now)
	if resp := signedPost(t, f, "/api/v1/sbom", h.ID, []byte(`{"bomFormat":"CycloneDX"}`)); resp.StatusCode != http.StatusConflict {
		t.Fatalf("sbom without dtrack: %d", resp.StatusCode)
	}
	if err := f.s.RefreshVulns(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestRefreshAdvisories(t *testing.T) {
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/home-assistant/core/") {
			w.Write([]byte(`[{"ghsa_id":"GHSA-core","summary":"Auth bypass","severity":"critical","state":"published","vulnerabilities":[{"vulnerable_version_range":"< 2026.11.3","patched_versions":"2026.11.3"}]}]`))
			return
		}
		w.Write([]byte(`[]`))
	}))
	defer gh.Close()
	f := newFleet(t)
	f.s.cfg.AdvisoryURL = gh.URL
	rep := lowDisk(50)
	rep.Components = []report.Component{{Type: report.ComponentHACore, Name: "core", Installed: "2026.11.2"}}
	h := f.host(rep, f.now)
	if err := f.s.RefreshAdvisories(context.Background()); err != nil {
		t.Fatal(err)
	}
	row := f.s.evaluate(context.Background(), h)
	found := false
	for _, c := range row.Status.Checks {
		if c.Key == "ha-advisory:core" && strings.Contains(c.Detail, "GHSA-core critical: Auth bypass, fixed in 2026.11.3") {
			found = true
		}
	}
	if !found {
		t.Fatalf("checks = %+v", row.Status.Checks)
	}
}

func TestImageProjects(t *testing.T) {
	rep := &report.Report{Components: []report.Component{
		{Type: report.ComponentContainer, Name: "a", Image: "nginx:1", Digest: "sha256:1", Extra: map[string]string{"state": "running"}},
		{Type: report.ComponentContainer, Name: "b", Image: "nginx:1", Digest: "sha256:1", Extra: map[string]string{"state": "running"}},
		{Type: report.ComponentContainer, Name: "c", Image: "app@sha256:2", Extra: map[string]string{"state": "running"}},
		{Type: report.ComponentHACore, Name: "core", Image: "ghcr.io/home-assistant/home-assistant:stable", Extra: map[string]string{"container": "a"}},
	}}
	ps := imageProjects(rep)
	if len(ps) != 2 || ps[0].ScanRef != "docker.io/library/nginx@sha256:1" || ps[1].Version != "sha256:2" {
		t.Fatalf("projects = %+v", ps)
	}
}

func keysOf(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
