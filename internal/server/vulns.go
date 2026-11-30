package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/stamp/hafleet/internal/imageref"
	"github.com/stamp/hafleet/internal/report"
	"github.com/stamp/hafleet/internal/server/advisories"
	"github.com/stamp/hafleet/internal/server/dtrack"
	"github.com/stamp/hafleet/internal/server/status"
	"github.com/stamp/hafleet/internal/server/store"
)

const (
	kvAdvisories = "advisories"
	kvScanned    = "dt:scanned"   // project key -> upload time (images)
	kvHostSBOM   = "dt:host-sbom" // host id -> upload time
	kvFindings   = "dt:findings"  // project key -> []status.Vuln

	maxSBOMBytes     = 64 << 20  // compressed
	maxSBOMExpanded  = 256 << 20 // after gunzip
	maxScansPerRun   = 20
	imageScanTimeout = 15 * time.Minute
)

// project identifies a Dependency-Track project.
type project struct {
	Name, Version string
	Where         string // shown to the user: "host" or the image
	ScanRef       string // what syft scans (images only)
}

func (p project) key() string { return p.Name + "@" + p.Version }

func hostProject(id string) project {
	return project{Name: "hafleet/host/" + id, Version: "current", Where: "host"}
}

// imageProjects lists the images that run on a host according to its report.
func imageProjects(rep *report.Report) []project {
	if rep == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []project
	for _, c := range rep.Components {
		if c.Image == "" {
			continue
		}
		switch c.Type {
		case report.ComponentContainer:
			if c.Extra["state"] != "running" {
				continue
			}
		case report.ComponentHACore, report.ComponentHASupervisor:
			if c.Extra["container"] != "" {
				continue // the container entry covers it
			}
		default:
			continue
		}
		r := imageref.Parse(c.Image)
		p := project{Name: "hafleet/image/" + r.Name(), Where: c.Image}
		switch {
		case c.Digest != "":
			p.Version, p.ScanRef = c.Digest, r.Name()+"@"+c.Digest
		case r.Digest != "":
			p.Version, p.ScanRef = r.Digest, r.Name()+"@"+r.Digest
		default:
			p.Version, p.ScanRef = r.Tag, r.Name()+":"+r.Tag
		}
		if !seen[p.key()] {
			seen[p.key()] = true
			out = append(out, p)
		}
	}
	return out
}

func (s *Server) kvMap(ctx context.Context, key string, v any) {
	if b, err := s.store.GetKV(ctx, key); err == nil {
		_ = json.Unmarshal(b, v)
	}
}

func (s *Server) setKVMap(ctx context.Context, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.store.SetKV(ctx, key, b, s.now())
}

// hostVulns assembles the findings for a host's own SBOM and its images.
func (s *Server) hostVulns(ctx context.Context, h store.HostSummary, rep *report.Report) []status.Vuln {
	if s.cfg.DTrack == nil {
		return nil
	}
	var findings map[string][]status.Vuln
	s.kvMap(ctx, kvFindings, &findings)
	if len(findings) == 0 {
		return nil
	}
	var out []status.Vuln
	for _, p := range append([]project{hostProject(h.ID)}, imageProjects(rep)...) {
		for _, v := range findings[p.key()] {
			v.Where = p.Where
			out = append(out, v)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CVSS > out[j].CVSS })
	return out
}

// sbom receives a host SBOM (CycloneDX JSON, optionally gzip) from an agent
// and forwards it to Dependency-Track.
func (s *Server) sbom(w http.ResponseWriter, r *http.Request, host store.Host, body []byte) {
	if s.cfg.DTrack == nil {
		writeError(w, http.StatusConflict, "vulnerability scanning is not configured on the server")
		return
	}
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid gzip body")
			return
		}
		body, err = io.ReadAll(io.LimitReader(zr, maxSBOMExpanded+1))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid gzip body")
			return
		}
		if len(body) > maxSBOMExpanded {
			writeError(w, http.StatusRequestEntityTooLarge, "SBOM too large after decompression")
			return
		}
	}
	var head struct {
		BOMFormat string `json:"bomFormat"`
	}
	if err := json.Unmarshal(body, &head); err != nil || head.BOMFormat != "CycloneDX" {
		writeError(w, http.StatusBadRequest, "expected a CycloneDX JSON SBOM")
		return
	}
	p := hostProject(host.ID)
	if err := s.cfg.DTrack.UploadBOM(r.Context(), p.Name, p.Version, body); err != nil {
		s.log.Error("upload host sbom", "host", host.ID, "err", err)
		writeError(w, http.StatusBadGateway, "could not upload to Dependency-Track")
		return
	}
	s.syncMu.Lock()
	uploads := map[string]time.Time{}
	s.kvMap(r.Context(), kvHostSBOM, &uploads)
	uploads[host.ID] = s.now()
	err := s.setKVMap(r.Context(), kvHostSBOM, uploads)
	s.syncMu.Unlock()
	if err != nil {
		s.log.Error("record sbom upload", "err", err)
	}
	s.log.Info("host sbom uploaded", "host", host.ID, "bytes", len(body))
	w.WriteHeader(http.StatusAccepted)
}

// scanImage produces a CycloneDX SBOM for an image with syft, pulling it
// straight from the registry (no container engine needed).
func (s *Server) scanImage(ctx context.Context, ref string) ([]byte, error) {
	bin := s.cfg.Syft
	if bin == "" {
		bin = "syft"
	}
	ctx, cancel := context.WithTimeout(ctx, imageScanTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "registry:"+ref, "-o", "cyclonedx-json", "-q") //nolint:gosec // G204: ref comes from agent reports, passed as one argument
	cmd.Env = append(cmd.Environ(), "SYFT_CHECK_FOR_APP_UPDATE=false")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return nil, fmt.Errorf("syft %s: %w: %s", ref, err, msg)
	}
	return stdout.Bytes(), nil
}

// RefreshAdvisories updates the cached GitHub Security Advisories.
func (s *Server) RefreshAdvisories(ctx context.Context) error {
	c := advisories.Client{HTTP: s.cfg.HTTP, Token: s.cfg.GitHubToken, BaseURL: s.cfg.AdvisoryURL}
	all := map[string][]status.Advisory{}
	var errs []error
	for kind, repo := range advisories.Repos {
		list, err := c.Fetch(ctx, repo)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		all[kind] = list
	}
	if len(all) == 0 {
		return errors.Join(errs...)
	}
	if err := s.setKVMap(ctx, kvAdvisories, all); err != nil {
		return err
	}
	return errors.Join(errs...)
}

// RefreshVulns scans new images, then refreshes findings for every project
// in use. Images are scanned once per digest, however many hosts run them.
func (s *Server) RefreshVulns(ctx context.Context) error {
	dt := s.cfg.DTrack
	if dt == nil {
		return nil
	}
	hosts, err := s.store.ListHosts(ctx)
	if err != nil {
		return err
	}
	var hostSBOMs map[string]time.Time
	s.kvMap(ctx, kvHostSBOM, &hostSBOMs)

	projects := map[string]project{}
	for _, h := range hosts {
		if h.Revoked {
			continue
		}
		if _, ok := hostSBOMs[h.ID]; ok {
			p := hostProject(h.ID)
			projects[p.key()] = p
		}
		raw, _, err := s.store.LatestReport(ctx, h.ID)
		if err != nil {
			continue
		}
		var rep report.Report
		if json.Unmarshal(raw, &rep) != nil {
			continue
		}
		for _, p := range imageProjects(&rep) {
			projects[p.key()] = p
		}
	}
	keys := make([]string, 0, len(projects))
	for k := range projects {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// Scan images that have not been uploaded yet.
	scanned := map[string]time.Time{}
	s.kvMap(ctx, kvScanned, &scanned)
	var errs []error
	n := 0
	for _, k := range keys {
		p := projects[k]
		if p.ScanRef == "" || !s.registryAllowed(p.ScanRef) {
			continue
		}
		if _, done := scanned[k]; done || n >= maxScansPerRun {
			continue
		}
		n++
		bom, err := s.scanImage(ctx, p.ScanRef)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := dt.UploadBOM(ctx, p.Name, p.Version, bom); err != nil {
			errs = append(errs, err)
			continue
		}
		scanned[k] = s.now()
	}
	if err := s.setKVMap(ctx, kvScanned, scanned); err != nil {
		return err
	}

	// Refresh findings. Projects still being processed are not found yet
	// and are picked up on the next run.
	findings := map[string][]status.Vuln{}
	for _, k := range keys {
		p := projects[k]
		uuid, err := dt.ProjectUUID(ctx, p.Name, p.Version)
		if errors.Is(err, dtrack.ErrNotFound) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		list, err := dt.Findings(ctx, uuid)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		vs := make([]status.Vuln, 0, len(list))
		for _, f := range list {
			vs = append(vs, status.Vuln{
				ID: f.Vulnerability.VulnID, Source: f.Vulnerability.Source, Severity: strings.ToUpper(f.Vulnerability.Severity),
				CVSS: f.Score(), Component: f.Component.Name, Version: f.Component.Version,
			})
		}
		findings[k] = vs
	}
	if err := s.setKVMap(ctx, kvFindings, findings); err != nil {
		return err
	}
	s.log.Info("vulnerability refresh done", "projects", len(keys), "scanned", n)
	return errors.Join(errs...)
}
