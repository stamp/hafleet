package server

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"time"

	"github.com/stamp/hafleet/internal/report"
	"github.com/stamp/hafleet/internal/server/alerts"
	"github.com/stamp/hafleet/internal/server/registry"
	"github.com/stamp/hafleet/internal/server/releases"
	"github.com/stamp/hafleet/internal/server/status"
	"github.com/stamp/hafleet/internal/server/store"
)

const (
	kvReleases = "releases"
	kvDigests  = "registry:digests"

	syncEvery     = 5 * time.Minute
	refreshEvery  = 6 * time.Hour
	syncTimeout   = 2 * time.Minute
	refreshTimout = 60 * time.Minute // image scans can take a while
)

// registryEntry caches what a tag pointed to when last checked.
type registryEntry struct {
	Digest    string    `json:"digest"`
	CheckedAt time.Time `json:"checked_at"`
	Error     string    `json:"error,omitempty"`
}

// evalContext gathers what the server knows beyond the report itself.
func (s *Server) evalContext(ctx context.Context, h store.HostSummary, rep *report.Report) status.Context {
	th := s.thresholds(ctx, h.Host)
	c := status.Context{Thresholds: &th}
	if b, err := s.store.GetKV(ctx, kvReleases); err == nil {
		_ = json.Unmarshal(b, &c.Releases)
	}
	if b, err := s.store.GetKV(ctx, kvDigests); err == nil {
		var entries map[string]registryEntry
		if json.Unmarshal(b, &entries) == nil {
			c.RemoteDigests = map[string]string{}
			for ref, e := range entries {
				if e.Digest != "" {
					c.RemoteDigests[ref] = e.Digest
				}
			}
		}
	}
	if b, err := s.store.GetKV(ctx, kvAdvisories); err == nil {
		_ = json.Unmarshal(b, &c.Advisories)
	}
	c.Vulns = s.hostVulns(ctx, h, rep)
	return c
}

// evaluate loads a host's latest report and evaluates it.
func (s *Server) evaluate(ctx context.Context, h store.HostSummary) hostRow {
	row := hostRow{Host: h}
	raw, received, err := s.store.LatestReport(ctx, h.ID)
	if err == nil {
		var rep report.Report
		if json.Unmarshal(raw, &rep) == nil {
			row.Report, row.Received = &rep, received
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		s.log.Error("load report", "host", h.ID, "err", err)
	}
	ec := s.evalContext(ctx, h, row.Report)
	status.AdjustOS(row.Report, ec.Releases)
	row.Status = status.EvaluateWith(row.Report, row.Received, s.now(), ec)
	row.Thresholds = *ec.Thresholds
	row.Vulns = ec.Vulns
	row.RemoteDigests = ec.RemoteDigests
	if h.Revoked {
		row.Status.Checks = append(row.Status.Checks, status.Check{Area: status.AreaOnline, Key: "revoked", Level: status.Info, Title: "Host revoked"})
	}
	// Acknowledged and snoozed alerts no longer colour the host.
	if open, err := s.store.ListAlerts(ctx, store.AlertFilter{HostID: h.ID, OpenOnly: true}); err == nil {
		quiet := map[string]bool{}
		for _, a := range open {
			if alerts.Silenced(a, s.now()) {
				quiet[a.Key] = true
			}
		}
		row.Status.Silence(quiet)
	} else {
		s.log.Warn("load alerts", "host", h.ID, "err", err)
	}
	return row
}

func (s *Server) syncHost(ctx context.Context, h store.HostSummary) error {
	row := s.evaluate(ctx, h)
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	return s.alerts.Sync(ctx, h, row.Status.Checks, row.Thresholds)
}

// syncHostByID re-evaluates one host after a report, in the background.
func (s *Server) syncHostByID(id string) {
	ctx, cancel := context.WithTimeout(context.Background(), syncTimeout)
	defer cancel()
	hosts, err := s.store.ListHosts(ctx)
	if err != nil {
		s.log.Error("sync host", "host", id, "err", err)
		return
	}
	for _, h := range hosts {
		if h.ID == id {
			if err := s.syncHost(ctx, h); err != nil {
				s.log.Error("sync host", "host", id, "err", err)
			}
			return
		}
	}
}

// SyncAll re-evaluates every host (offline detection, grace periods,
// snoozes that ran out) and sends the daily digest when due.
func (s *Server) SyncAll(ctx context.Context) {
	hosts, err := s.store.ListHosts(ctx)
	if err != nil {
		s.log.Error("sync all", "err", err)
		return
	}
	for _, h := range hosts {
		if err := s.syncHost(ctx, h); err != nil {
			s.log.Error("sync host", "host", h.ID, "err", err)
		}
	}
	if err := s.alerts.SendDigest(ctx, func(h store.Host) status.Thresholds { return s.thresholds(ctx, h) }); err != nil {
		s.log.Error("daily digest", "err", err)
	}
}

// RefreshReleases updates the cached Home Assistant release feed.
func (s *Server) RefreshReleases(ctx context.Context) error {
	r, err := releases.Fetch(ctx, s.cfg.HTTP, s.cfg.ReleaseURL)
	if err != nil {
		return err
	}
	forks, ferr := releases.FetchForks(ctx, s.cfg.HTTP, s.cfg.GitHubAPI)
	if ferr != nil {
		s.log.Warn("unofficial HAOS releases", "err", ferr)
	}
	if len(forks) < len(status.OSForkRepos()) {
		// Keep what the last successful lookup found.
		var old status.Releases
		if b, err := s.store.GetKV(ctx, kvReleases); err == nil && json.Unmarshal(b, &old) == nil {
			for repo, v := range old.ForkOS {
				if _, ok := forks[repo]; !ok {
					forks[repo] = v
				}
			}
		}
	}
	r.ForkOS = forks
	b, _ := json.Marshal(r)
	return s.store.SetKV(ctx, kvReleases, b, s.now())
}

// RefreshRegistry looks up the current digest of every image tag that runs
// somewhere in the fleet. Each tag is checked once, however many hosts run
// it.
func (s *Server) RefreshRegistry(ctx context.Context) error {
	hosts, err := s.store.ListHosts(ctx)
	if err != nil {
		return err
	}
	refs := map[string]bool{}
	for _, h := range hosts {
		if h.Revoked {
			continue
		}
		raw, _, err := s.store.LatestReport(ctx, h.ID)
		if err != nil {
			continue
		}
		var rep report.Report
		if json.Unmarshal(raw, &rep) != nil {
			continue
		}
		for _, c := range rep.Components {
			if c.Type == report.ComponentContainer && c.Image != "" && c.Digest != "" && c.Extra["state"] == "running" {
				refs[c.Image] = true
			}
		}
	}
	sorted := make([]string, 0, len(refs))
	for r := range refs {
		sorted = append(sorted, r)
	}
	sort.Strings(sorted)

	checker := registry.Checker{HTTP: s.cfg.HTTP}
	entries := map[string]registryEntry{}
	failed, skipped := 0, 0
	for _, ref := range sorted {
		if !s.registryAllowed(ref) {
			skipped++
			continue
		}
		d, err := checker.Digest(ctx, ref)
		e := registryEntry{Digest: d, CheckedAt: s.now()}
		if err != nil {
			if errors.Is(err, registry.ErrNoTag) {
				continue
			}
			e.Error = err.Error()
			failed++
		}
		entries[ref] = e
	}
	b, _ := json.Marshal(entries)
	if err := s.store.SetKV(ctx, kvDigests, b, s.now()); err != nil {
		return err
	}
	s.log.Info("registry check done", "images", len(entries), "failed", failed, "skipped_not_allowed", skipped)
	return nil
}

// RunBackground runs alert syncs and refresh jobs until ctx is cancelled.
func (s *Server) RunBackground(ctx context.Context) {
	refresh := func() {
		rctx, cancel := context.WithTimeout(ctx, refreshTimout)
		defer cancel()
		if err := s.RefreshReleases(rctx); err != nil {
			s.log.Warn("release feed", "err", err)
		}
		if err := s.RefreshAdvisories(rctx); err != nil {
			s.log.Warn("security advisories", "err", err)
		}
		if !s.cfg.DisableRegistry {
			if err := s.RefreshRegistry(rctx); err != nil {
				s.log.Warn("registry check", "err", err)
			}
		}
		if err := s.RefreshVulns(rctx); err != nil {
			s.log.Warn("vulnerability scan", "err", err)
		}
	}
	sync := func() {
		sctx, cancel := context.WithTimeout(ctx, syncTimeout)
		defer cancel()
		s.SyncAll(sctx)
	}

	// Sync first so a slow release feed or registry does not delay alerts.
	sync()
	refresh()
	syncT := time.NewTicker(syncEvery)
	defer syncT.Stop()
	refreshT := time.NewTicker(refreshEvery)
	defer refreshT.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-syncT.C:
			sync()
		case <-refreshT.C:
			refresh()
		}
	}
}

func parseID(s string) (int64, error) { return strconv.ParseInt(s, 10, 64) }
