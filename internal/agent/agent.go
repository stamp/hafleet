// Package agent runs collectors on an interval and pushes reports to the
// hafleet server. The agent only ever makes outbound HTTPS requests.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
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
	Log      *slog.Logger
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
}

// New validates cfg and returns an Agent.
func New(cfg Config) (*Agent, error) {
	if cfg.Server == "" {
		return nil, errors.New("server URL is required")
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
	if interval <= 0 {
		interval = defaultInterval
		if cfg, err := a.client.Config(ctx, a.state); err != nil {
			a.log.Warn("fetch config", "err", err)
		} else if cfg.IntervalSeconds > 0 {
			interval = time.Duration(cfg.IntervalSeconds) * time.Second
		}
	}
	interval = max(interval, minInterval)

	if err := a.client.Report(ctx, a.state, r); err != nil {
		return interval, fmt.Errorf("send report: %w", err)
	}
	a.log.Info("report sent", "components", len(r.Components), "errors", len(r.Errors), "next_in", interval.String())
	return interval, nil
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
