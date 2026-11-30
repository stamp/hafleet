// Command hafleet-agent collects host status and pushes it to a hafleet
// server.
//
//	hafleet-agent -mode linux   # Linux host with Docker/Podman, in a container
//	hafleet-agent -mode haos    # inside the Home Assistant app
//
// Configuration is read from the environment (linux) or from the app
// options in /data/options.json (haos). See README.md.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/stamp/hafleet/internal/agent"
	"github.com/stamp/hafleet/internal/agent/collect"
	"github.com/stamp/hafleet/internal/agent/collect/apt"
	"github.com/stamp/hafleet/internal/agent/collect/backupfiles"
	"github.com/stamp/hafleet/internal/agent/collect/containers"
	"github.com/stamp/hafleet/internal/agent/collect/hacore"
	"github.com/stamp/hafleet/internal/agent/collect/haos"
	"github.com/stamp/hafleet/internal/agent/collect/hostinfo"
	"github.com/stamp/hafleet/internal/agent/hostfs"
	"github.com/stamp/hafleet/internal/api"
	"github.com/stamp/hafleet/internal/report"
	"github.com/stamp/hafleet/internal/version"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// haosOptions mirrors the options in apps/haos/config.yaml.
type haosOptions struct {
	Enroll          string `json:"enroll"`
	Server          string `json:"server"`
	EnrollToken     string `json:"enroll_token"`
	IntervalMinutes int    `json:"interval_minutes"`
	LogLevel        string `json:"log_level"`
}

// applyEnroll sets the server and enrollment token from an onboarding link
// (<server>/e/<token>), or from a separate server URL and token. An
// explicit server URL wins over the link's.
func applyEnroll(cfg *agent.Config, link, server, token string) error {
	if strings.TrimSpace(link) != "" {
		s, t, err := api.ParseEnrollLink(link)
		if err != nil {
			return err
		}
		cfg.Server, cfg.EnrollToken = s, t
	}
	if server != "" {
		cfg.Server = server
	}
	if token != "" {
		cfg.EnrollToken = token
	}
	return nil
}

func main() {
	mode := flag.String("mode", env("HAFLEET_MODE", report.KindLinux), "agent mode: linux or haos")
	once := flag.Bool("once", false, "collect and send one report, then exit")
	dump := flag.Bool("dump", false, "print the collected report as JSON and exit (no server needed)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version.Version, version.Commit)
		return
	}
	if err := run(*mode, *once, *dump); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(mode string, once, dump bool) error {
	cfg := agent.Config{Kind: mode}
	logLevel := env("HAFLEET_LOG_LEVEL", "info")

	switch mode {
	case report.KindLinux:
		if err := applyEnroll(&cfg, os.Getenv("HAFLEET_ENROLL"), os.Getenv("HAFLEET_SERVER"), os.Getenv("HAFLEET_ENROLL_TOKEN")); err != nil {
			return fmt.Errorf("HAFLEET_ENROLL: %w", err)
		}
		cfg.StateDir = env("HAFLEET_STATE_DIR", "/var/lib/hafleet-agent")
		if v := os.Getenv("HAFLEET_INTERVAL"); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil {
				return fmt.Errorf("HAFLEET_INTERVAL: %w", err)
			}
			cfg.Interval = d
		}
		root := env("HAFLEET_HOST_ROOT", "/host")
		hfs := hostfs.New(root)
		cfg.Collectors = []collect.Collector{
			hostinfo.Collector{Root: root, ProcRoot: "/proc"},
			apt.Collector{FS: hfs},
			containers.Collector{Host: env("DOCKER_HOST", containers.DefaultHost), FS: hfs},
			backupfiles.Collector{FS: hfs, Dir: env("HAFLEET_BACKUP_STATUS_DIR", backupfiles.DefaultDir)},
		}
		if os.Getenv("HAFLEET_HOST_SBOM") != "off" {
			cfg.SBOM = agent.SyftHostSBOM(env("HAFLEET_SYFT", "syft"), root)
		}
		// Home Assistant Container: Core is reached with a long-lived token.
		if haURL, haToken := os.Getenv("HAFLEET_HA_URL"), os.Getenv("HAFLEET_HA_TOKEN"); haURL != "" && haToken != "" {
			cfg.Collectors = append(cfg.Collectors, hacore.Collector{URL: hacore.WSURL(haURL), Token: haToken})
		} else if haURL != "" {
			return errors.New("HAFLEET_HA_URL is set but HAFLEET_HA_TOKEN is empty")
		}

	case report.KindHAOS:
		opts, err := readHAOSOptions(env("HAFLEET_OPTIONS_FILE", "/data/options.json"))
		if err != nil {
			return err
		}
		if err := applyEnroll(&cfg, opts.Enroll, opts.Server, opts.EnrollToken); err != nil {
			return fmt.Errorf("enroll: %w", err)
		}
		cfg.StateDir = env("HAFLEET_STATE_DIR", "/data")
		if opts.IntervalMinutes > 0 {
			cfg.Interval = time.Duration(opts.IntervalMinutes) * time.Minute
		}
		if opts.LogLevel != "" {
			logLevel = opts.LogLevel
		}
		token := os.Getenv("SUPERVISOR_TOKEN")
		if token == "" {
			return errors.New("SUPERVISOR_TOKEN is not set; is hassio_api enabled for the app?")
		}
		cfg.Collectors = []collect.Collector{
			haos.Collector{URL: env("HAFLEET_SUPERVISOR_URL", haos.DefaultURL), Token: token},
			// Runs after the Supervisor collector so its backup data replaces
			// the plain Supervisor backup list.
			hacore.Collector{URL: env("HAFLEET_HA_WS_URL", hacore.SupervisorURL), Token: token},
		}

	default:
		return fmt.Errorf("unknown mode %q (want linux or haos)", mode)
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(logLevel)); err != nil {
		return fmt.Errorf("log level: %w", err)
	}
	cfg.Log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	if dump {
		cfg.Server = "http://unused" // Collect does not contact the server
	}
	a, err := agent.New(cfg)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if dump {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(a.Collect(ctx))
	}
	cfg.Log.Info("hafleet-agent starting", "mode", mode, "version", version.Version, "server", cfg.Server)
	if once {
		_, err := a.RunOnce(ctx)
		return err
	}
	if err := a.Run(ctx); !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

func readHAOSOptions(path string) (haosOptions, error) {
	var o haosOptions
	b, err := os.ReadFile(path)
	if err != nil {
		return o, fmt.Errorf("read app options: %w", err)
	}
	if err := json.Unmarshal(b, &o); err != nil {
		return o, fmt.Errorf("parse app options: %w", err)
	}
	return o, nil
}
