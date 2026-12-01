// Package agent runs collectors on an interval and pushes reports to the
// hafleet server. The agent only ever makes outbound HTTPS requests.
package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/stamp/hafleet/internal/agent/collect"
	"github.com/stamp/hafleet/internal/report"
	"github.com/stamp/hafleet/internal/version"
)

// Config configures an Agent.
type Config struct {
	Kind        string // report.KindLinux or report.KindHAOS
	Server      string
	EnrollToken string
	StateDir    string
	Collectors  []collect.Collector
	// Interval overrides the server-provided interval when > 0.
	Interval time.Duration
	// SBOM produces a CycloneDX JSON SBOM of the host; nil disables host
	// SBOMs. It runs at most daily, and only when the server asks for it.
	SBOM func(ctx context.Context) ([]byte, error)
	Log  *slog.Logger
}

const (
	defaultInterval = 15 * time.Minute
	minInterval     = time.Minute
	firstRetry      = 30 * time.Second
)

// Agent is a running agent.
type Agent struct {
	cfg    Config
	client *Client
	state  *State
	log    *slog.Logger
	// securitySeen is when each pending security update was first seen.
	securitySeen map[string]time.Time
}

// New validates cfg and returns an Agent.
func New(cfg Config) (*Agent, error) {
	if cfg.Server == "" && cfg.StateDir != "" {
		// Enrolled from an onboarding link that is no longer configured:
		// the server address was saved with the identity.
		if st, err := LoadState(cfg.StateDir); err == nil && st != nil {
			cfg.Server = st.Server
		}
	}
	if cfg.Server == "" {
		return nil, errors.New("server URL is required (set an enrollment link or the server address)")
	}
	if cfg.Kind != report.KindLinux && cfg.Kind != report.KindHAOS {
		return nil, fmt.Errorf("unknown agent kind %q", cfg.Kind)
	}
	if cfg.StateDir == "" {
		return nil, errors.New("state dir is required")
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	return &Agent{cfg: cfg, client: NewClient(cfg.Server), log: log}, nil
}

func userAgent() string {
	return "hafleet-agent/" + version.Version + " (" + runtime.GOOS + "/" + runtime.GOARCH + ")"
}

// Collect runs all collectors and returns the report. Collector failures
// are recorded in the report, not returned.
func (a *Agent) Collect(ctx context.Context) *report.Report {
	r := &report.Report{
		Schema:      report.SchemaVersion,
		Agent:       report.Agent{Kind: a.cfg.Kind, Version: version.Version},
		CollectedAt: time.Now().UTC(),
	}
	for _, c := range a.cfg.Collectors {
		if err := c.Collect(ctx, r); err != nil {
			a.log.Warn("collector failed", "collector", c.Name(), "err", err)
			r.Errors = append(r.Errors, report.CollectorError{Collector: c.Name(), Message: err.Error()})
		}
	}
	a.markSecuritySince(r, time.Now())
	return r
}

func (a *Agent) ensureEnrolled(ctx context.Context, hostname string) error {
	if a.state != nil {
		return nil
	}
	st, err := LoadState(a.cfg.StateDir)
	if err != nil {
		return fmt.Errorf("load state: %w", err)
	}
	if st != nil {
		a.state = st
		return nil
	}
	if a.cfg.EnrollToken == "" {
		return errors.New("not enrolled and no enrollment token configured")
	}
	st, err = a.client.Enroll(ctx, a.cfg.EnrollToken, hostname, a.cfg.Kind, version.Version)
	if err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	if err := st.Save(a.cfg.StateDir); err != nil {
		return fmt.Errorf("save state: %w", err)
	}
	a.log.Info("enrolled", "host_id", st.HostID, "server", a.cfg.Server)
	a.state = st
	return nil
}

// RunOnce collects and sends one report. It returns the interval to wait
// before the next run.
func (a *Agent) RunOnce(ctx context.Context) (time.Duration, error) {
	r := a.Collect(ctx)
	if r.Host.Hostname == "" {
		return 0, errors.New("could not determine hostname")
	}
	if err := a.ensureEnrolled(ctx, r.Host.Hostname); err != nil {
		return 0, err
	}

	interval := a.cfg.Interval
	serverCfg, cfgErr := a.client.Config(ctx, a.state)
	if cfgErr != nil {
		a.log.Warn("fetch config", "err", cfgErr)
	}
	if cfgErr == nil && (serverCfg.RotateSecret || a.rotationDue()) {
		if err := a.rotate(ctx); err != nil {
			a.log.Error("rotate secret", "err", err) // the old secret keeps working
		}
	}
	if interval <= 0 {
		interval = defaultInterval
		if cfgErr == nil && serverCfg.IntervalSeconds > 0 {
			interval = time.Duration(serverCfg.IntervalSeconds) * time.Second
		}
	}
	interval = max(interval, minInterval)

	if err := a.client.Report(ctx, a.state, r); err != nil {
		return interval, fmt.Errorf("send report: %w", err)
	}
	a.log.Info("report sent", "components", len(r.Components), "errors", len(r.Errors), "next_in", interval.String())

	if cfgErr == nil && serverCfg.SBOMEnabled && a.cfg.SBOM != nil && a.sbomDue() {
		if err := a.sendSBOM(ctx); err != nil {
			a.log.Error("host sbom", "err", err)
		}
	}
	return interval, nil
}

// RotateEvery is how often the agent rotates its secret on its own.
const RotateEvery = 30 * 24 * time.Hour

func (a *Agent) rotationDue() bool {
	if a.state.RotatedAt.IsZero() {
		// State from before rotation existed: start the clock now.
		a.state.RotatedAt = time.Now().UTC()
		if err := a.state.Save(a.cfg.StateDir); err != nil {
			a.log.Warn("save state", "err", err)
		}
		return false
	}
	return time.Since(a.state.RotatedAt) >= RotateEvery
}

// rotate gets a new secret and saves it before using it. If saving fails
// the old secret is kept; the server still accepts it.
func (a *Agent) rotate(ctx context.Context) error {
	next, err := a.client.Rotate(ctx, a.state)
	if err != nil {
		return err
	}
	if err := next.Save(a.cfg.StateDir); err != nil {
		return fmt.Errorf("save rotated secret: %w", err)
	}
	a.state = next
	a.log.Info("secret rotated")
	return nil
}

// SBOMEvery is how often the host SBOM is regenerated.
const SBOMEvery = 24 * time.Hour

const sbomStamp = "sbom-sent"

func (a *Agent) sbomDue() bool {
	info, err := os.Stat(filepath.Join(a.cfg.StateDir, sbomStamp))
	return err != nil || time.Since(info.ModTime()) >= SBOMEvery
}

func (a *Agent) sendSBOM(ctx context.Context) error {
	start := time.Now()
	bom, err := a.cfg.SBOM(ctx)
	if err != nil {
		// Do not retry a failing scan every interval; try again tomorrow.
		_ = touch(filepath.Join(a.cfg.StateDir, sbomStamp))
		return fmt.Errorf("generate: %w", err)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(bom); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if err := a.client.SBOM(ctx, a.state, gz.Bytes()); err != nil {
		return fmt.Errorf("upload: %w", err)
	}
	a.log.Info("host sbom sent", "bytes", len(bom), "compressed", gz.Len(), "took", time.Since(start).Round(time.Second).String())
	return touch(filepath.Join(a.cfg.StateDir, sbomStamp))
}

func touch(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	now := time.Now()
	return os.Chtimes(path, now, now)
}

// Run loops until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	retry := firstRetry
	for {
		interval, err := a.RunOnce(ctx)
		wait := jitter(interval)
		switch {
		case err == nil:
			retry = firstRetry
		case errors.Is(err, ErrRevoked):
			a.log.Error("this host is revoked on the server; reports are ignored", "err", err)
			wait = jitter(max(interval, defaultInterval))
		case errors.Is(err, ErrUnauthorized) && a.state != nil:
			a.log.Error("server rejected our identity; remove the state file and enroll again with a new token",
				"err", err, "state_dir", a.cfg.StateDir)
			wait = jitter(max(interval, defaultInterval))
		default:
			a.log.Error("run failed", "err", err, "retry_in", retry.String())
			wait = retry
			retry = min(retry*2, max(interval, defaultInterval))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// jitter spreads agents out by ±10 %.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	spread := float64(d) * 0.1
	return d + time.Duration((rand.Float64()*2-1)*spread) //nolint:gosec // jitter needs no cryptographic randomness
}
