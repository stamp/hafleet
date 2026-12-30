// Command hafleet-server is the central hafleet server.
//
// Usage:
//
//	hafleet-server [serve]                      run the server (default)
//	hafleet-server token create [-name NAME] [-tag TAG]... [-ttl 24h]
//	                                            create an onboarding link
//	hafleet-server version
//
// Configuration is read from the environment, see README.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // the distroless image has no zoneinfo

	"github.com/stamp/hafleet/internal/api"
	"github.com/stamp/hafleet/internal/server"
	"github.com/stamp/hafleet/internal/server/store"
	"github.com/stamp/hafleet/internal/server/store/sqlstore"
	"github.com/stamp/hafleet/internal/version"
)

// minAdminTokenLen keeps the admin token out of reach of guessing, since it
// is the only credential for the portal and admin API.
const minAdminTokenLen = 32

type config struct {
	listen          string
	agentListen     string
	dbPath          string
	adminToken      string
	interval        time.Duration
	reportRetention time.Duration
	backupDir       string
	backupKeep      int
	logLevel        slog.Level
	insecureCookies bool
	tokenLoginOff   bool
	agentURL        string
	publicURL       string
	trustedProxies  []netip.Prefix
	registries      []string
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func loadConfig() (config, error) {
	c := config{
		listen: env("HAFLEET_LISTEN", ":8080"),
		// Optional second listener with only the agent API.
		agentListen: os.Getenv("HAFLEET_AGENT_LISTEN"),
		dbPath:      env("HAFLEET_DATABASE_PATH", "/data/hafleet.db"),
		adminToken:  os.Getenv("HAFLEET_ADMIN_TOKEN"),
	}
	var err error
	if c.interval, err = time.ParseDuration(env("HAFLEET_AGENT_INTERVAL", "15m")); err != nil {
		return c, fmt.Errorf("HAFLEET_AGENT_INTERVAL: %w", err)
	}
	if c.reportRetention, err = time.ParseDuration(env("HAFLEET_REPORT_RETENTION", "720h")); err != nil {
		return c, fmt.Errorf("HAFLEET_REPORT_RETENTION: %w", err)
	}
	c.backupDir = env("HAFLEET_BACKUP_DIR", filepath.Join(filepath.Dir(c.dbPath), "backup"))
	if c.backupDir == "off" {
		c.backupDir = ""
	}
	if c.backupKeep, err = strconv.Atoi(env("HAFLEET_BACKUP_KEEP", "14")); err != nil {
		return c, fmt.Errorf("HAFLEET_BACKUP_KEEP: %w", err)
	}
	c.agentURL = strings.TrimRight(os.Getenv("HAFLEET_AGENT_URL"), "/")
	c.publicURL = strings.TrimRight(os.Getenv("HAFLEET_PUBLIC_URL"), "/")
	switch strings.ToLower(os.Getenv("HAFLEET_TOKEN_LOGIN")) {
	case "", "on", "true", "1":
	case "off", "false", "0":
		c.tokenLoginOff = true
	default:
		return c, errors.New("HAFLEET_TOKEN_LOGIN must be on or off")
	}
	if v := os.Getenv("HAFLEET_INSECURE_COOKIES"); v != "" {
		if c.insecureCookies, err = strconv.ParseBool(v); err != nil {
			return c, fmt.Errorf("HAFLEET_INSECURE_COOKIES: %w", err)
		}
	}
	if c.trustedProxies, err = server.ParseTrustedProxies(os.Getenv("HAFLEET_TRUSTED_PROXIES")); err != nil {
		return c, fmt.Errorf("HAFLEET_TRUSTED_PROXIES: %w", err)
	}
	for _, r := range strings.FieldsFunc(os.Getenv("HAFLEET_REGISTRIES"), func(r rune) bool { return r == ',' || r == ' ' }) {
		c.registries = append(c.registries, strings.ToLower(r))
	}
	if err := c.logLevel.UnmarshalText([]byte(env("HAFLEET_LOG_LEVEL", "info"))); err != nil {
		return c, fmt.Errorf("HAFLEET_LOG_LEVEL: %w", err)
	}
	return c, nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.logLevel}))

	cmd := "serve"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "serve":
		return serve(cfg, log)
	case "token":
		return tokenCmd(cfg, args)
	case "user":
		return userCmd(cfg, args)
	case "version":
		fmt.Println(version.Version, version.Commit)
		return nil
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func serve(cfg config, log *slog.Logger) error {
	if len(cfg.adminToken) < minAdminTokenLen {
		return fmt.Errorf("HAFLEET_ADMIN_TOKEN must be at least %d characters; generate one with: openssl rand -base64 32", minAdminTokenLen)
	}
	if cfg.insecureCookies {
		log.Warn("HAFLEET_INSECURE_COOKIES is on: the session cookie is also sent over plain HTTP")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := sqlstore.Open(ctx, cfg.dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	notifier, channels, err := notifiersFromEnv()
	if err != nil {
		return err
	}
	alertCfg, err := alertConfigFromEnv()
	if err != nil {
		return err
	}
	if alertCfg.PublicURL == "" {
		log.Warn("HAFLEET_PUBLIC_URL is not set; notifications will have no links")
	}
	srv := server.New(st, server.Config{
		AdminToken: cfg.adminToken, Interval: cfg.interval, InsecureCookies: cfg.insecureCookies,
		DisableTokenLogin: cfg.tokenLoginOff,
		TrustedProxies:    cfg.trustedProxies, Registries: cfg.registries,
		AgentURL: cfg.agentURL,
		Notifier: notifier, Alerts: alertCfg,
		DisableRegistry: os.Getenv("HAFLEET_REGISTRY_CHECK") == "off",
		DTrack:          dtrackFromEnv(),
		Syft:            env("HAFLEET_SYFT", "syft"),
		GitHubToken:     os.Getenv("HAFLEET_GITHUB_TOKEN"),
	}, log, nil)
	if os.Getenv("HAFLEET_DTRACK_URL") != "" && os.Getenv("HAFLEET_DTRACK_API_KEY") == "" {
		log.Warn("HAFLEET_DTRACK_URL is set but HAFLEET_DTRACK_API_KEY is empty; vulnerability scanning stays off until the key is set")
	}
	log.Info("notifications", "channels", channels, "digest", alertCfg.Digest, "timezone", alertCfg.Location.String())
	go srv.RunBackground(ctx)
	newHTTP := func(addr string, h http.Handler) *http.Server {
		return &http.Server{
			Addr:              addr,
			Handler:           h,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       10 * time.Minute, // host SBOM uploads over slow links
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
	}
	servers := []*http.Server{newHTTP(cfg.listen, srv.Handler())}
	if cfg.agentListen != "" {
		if cfg.agentListen == cfg.listen {
			return errors.New("HAFLEET_AGENT_LISTEN must differ from HAFLEET_LISTEN")
		}
		servers = append(servers, newHTTP(cfg.agentListen, srv.AgentHandler()))
	}

	go server.RunMaintenance(ctx, st, server.MaintenanceConfig{
		ReportRetention: cfg.reportRetention,
		BackupDir:       cfg.backupDir,
		BackupKeep:      cfg.backupKeep,
	}, log)

	errc := make(chan error, len(servers))
	log.Info("hafleet-server listening", "addr", cfg.listen, "agent_addr", cfg.agentListen, "db", cfg.dbPath, "version", version.Version)
	for _, hs := range servers {
		go func() { errc <- hs.ListenAndServe() }()
	}

	var runErr error
	select {
	case runErr = <-errc:
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, hs := range servers {
		if err := hs.Shutdown(shutdownCtx); err != nil && runErr == nil {
			runErr = err
		}
	}
	if errors.Is(runErr, http.ErrServerClosed) {
		return nil
	}
	return runErr
}

func openStore(cfg config) (*sqlstore.Store, error) {
	return sqlstore.Open(context.Background(), cfg.dbPath)
}

// stringList collects a repeatable flag.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

// userCmd lists portal users or prints a login link for one, creating
// the user if needed. It is how the first user gets in when the admin
// token login is turned off.
func userCmd(cfg config, args []string) error {
	const usage = "usage: user list | user link NAME"
	if len(args) == 0 {
		return errors.New(usage)
	}
	st, err := openStore(cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	switch {
	case args[0] == "list" && len(args) == 1:
		users, err := st.ListUsers(ctx)
		if err != nil {
			return err
		}
		for _, u := range users {
			fmt.Printf("%s\t%d passkeys\tadded %s\n", u.Name, u.Passkeys, u.CreatedAt.Local().Format("2006-01-02"))
		}
		return nil
	case args[0] == "link" && len(args) == 2:
		if cfg.publicURL == "" {
			return errors.New("set HAFLEET_PUBLIC_URL, the portal's address, to make login links")
		}
		name := strings.TrimSpace(args[1])
		var user store.User
		users, err := st.ListUsers(ctx)
		if err != nil {
			return err
		}
		for _, u := range users {
			if strings.EqualFold(u.Name, name) {
				user = u
			}
		}
		if user.ID == 0 {
			if user, err = server.CreateUser(ctx, st, name, time.Now()); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "added user %s\n", user.Name)
		}
		token, err := server.IssueLoginLink(ctx, st, user.ID, 0, server.LoginLinkTTL, time.Now())
		if err != nil {
			return err
		}
		fmt.Println(cfg.publicURL + server.PathLoginLink + token)
		fmt.Fprintf(os.Stderr, "logs in as %s, single use, expires in %s\n", user.Name, server.LoginLinkTTL)
		return nil
	}
	return errors.New(usage)
}

func tokenCmd(cfg config, args []string) error {
	if len(args) == 0 || args[0] != "create" {
		return errors.New("usage: token create [-name NAME] [-tag TAG]... [-ttl 24h]")
	}
	fs := flag.NewFlagSet("token create", flag.ContinueOnError)
	name := fs.String("name", "", "name for the new host")
	var tags stringList
	fs.Var(&tags, "tag", "tag for the new host (repeatable)")
	ttl := fs.Duration("ttl", server.DefaultTokenTTL, "token lifetime")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	st, err := openStore(cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	token, expires, err := server.IssueEnrollToken(context.Background(), st, *name, tags, *ttl, time.Now())
	if err != nil {
		return err
	}
	base := cfg.agentURL
	if base == "" {
		base = cfg.publicURL
	}
	if base != "" {
		fmt.Println(api.EnrollLink(base, token))
	} else {
		fmt.Println(token)
		fmt.Println("(set HAFLEET_AGENT_URL or HAFLEET_PUBLIC_URL to get an onboarding link)")
	}
	fmt.Printf("expires %s, single use\n", expires.Local().Format(time.RFC3339))
	return nil
}
