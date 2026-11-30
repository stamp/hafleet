// Package server implements the hafleet HTTP API.
package server

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stamp/hafleet/internal/api"
	"github.com/stamp/hafleet/internal/auth"
	"github.com/stamp/hafleet/internal/imageref"
	"github.com/stamp/hafleet/internal/report"
	"github.com/stamp/hafleet/internal/server/alerts"
	"github.com/stamp/hafleet/internal/server/dtrack"
	"github.com/stamp/hafleet/internal/server/notify"
	"github.com/stamp/hafleet/internal/server/store"
	"github.com/stamp/hafleet/internal/version"
)

const (
	maxReportBytes = 2 << 20  // 2 MiB
	maxSmallBody   = 64 << 10 // 64 KiB
	// maxConcurrentReports and maxConcurrentSBOMs bound the memory used by
	// uploads in flight; more requests get 503 and retry later.
	maxConcurrentReports = 32
	maxConcurrentSBOMs   = 2
	// DefaultTokenTTL is how long an enrollment token is valid.
	DefaultTokenTTL = 24 * time.Hour
	// DefaultInterval is the report interval handed to agents.
	DefaultInterval = 15 * time.Minute
)

// Config configures a Server.
type Config struct {
	AdminToken string
	Interval   time.Duration
	// AgentURL is the address agents use (shown with new enrollment
	// tokens); defaults to the public URL.
	AgentURL string
	// TrustedProxies are the reverse proxies whose X-Forwarded-For header
	// is believed when finding the client address (logs, login limits).
	TrustedProxies []netip.Prefix
	// InsecureCookies drops the Secure flag from the portal session cookie,
	// for running the portal over plain HTTP (local testing only).
	InsecureCookies bool

	// Notifier receives alert notifications; nil disables them.
	Notifier notify.Notifier
	// Alerts configures links and the daily digest.
	Alerts alerts.Config
	// ReleaseURL overrides the Home Assistant release feed (tests).
	ReleaseURL string
	// HTTP is used for the release feed and registry lookups.
	HTTP *http.Client
	// DisableRegistry turns off registry digest lookups.
	DisableRegistry bool
	// Registries lists the registry hosts the server may contact for
	// digest lookups and image scans; nil means DefaultRegistries. Image
	// references come from agents, so this keeps them from pointing the
	// server at internal hosts.
	Registries []string

	// DTrack enables SBOM uploads and vulnerability findings; nil disables.
	DTrack *dtrack.Client
	// Syft is the syft binary used to scan images (default "syft").
	Syft string
	// GitHubToken raises the rate limit for security advisory lookups.
	GitHubToken string
	// AdvisoryURL overrides the GitHub API base URL (tests).
	AdvisoryURL string
}

// DefaultRegistries are the public registries contacted for image references.
var DefaultRegistries = []string{
	"docker.io", "ghcr.io", "quay.io", "lscr.io", "gcr.io", "registry.k8s.io",
	"mcr.microsoft.com", "public.ecr.aws", "registry.gitlab.com", "codeberg.org",
}

// registryAllowed reports whether the registry of an image reference is in
// the configured allowlist.
func (s *Server) registryAllowed(ref string) bool {
	list := s.cfg.Registries
	if list == nil {
		list = DefaultRegistries
	}
	return slices.Contains(list, strings.ToLower(imageref.Parse(ref).Registry))
}

// Server serves the agent and admin API.
type Server struct {
	store  store.Store
	cfg    Config
	log    *slog.Logger
	now    func() time.Time
	alerts *alerts.Engine
	syncMu sync.Mutex // serialises alert syncs

	// Caps on concurrent large agent uploads (memory use).
	reportSem, sbomSem chan struct{}
	// logins limits failed portal logins and admin API calls per client.
	logins *limiter
}

// New returns a Server. now may be nil (time.Now).
func New(st store.Store, cfg Config, log *slog.Logger, now func() time.Time) *Server {
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	return &Server{store: st, cfg: cfg, log: log, now: now,
		alerts:    alerts.New(st, cfg.Notifier, cfg.Alerts, log, now),
		reportSem: make(chan struct{}, maxConcurrentReports),
		sbomSem:   make(chan struct{}, maxConcurrentSBOMs),
		logins:    newLimiter(maxFailedLogins, failedLoginWindow, now)}
}

// Handler returns the HTTP handler with all routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.agentRoutes(mux)

	// Admin API.
	mux.HandleFunc("GET /api/v1/sites", s.admin(s.listSites))
	mux.HandleFunc("POST /api/v1/sites", s.admin(s.createSite))
	mux.HandleFunc("PATCH /api/v1/sites/{id}", s.admin(s.renameSite))
	mux.HandleFunc("GET /api/v1/sites/{id}/enroll-tokens", s.admin(s.listTokens))
	mux.HandleFunc("POST /api/v1/sites/{id}/enroll-tokens", s.admin(s.createToken))
	mux.HandleFunc("DELETE /api/v1/sites/{id}/enroll-tokens/{tid}", s.admin(s.deleteToken))
	mux.HandleFunc("GET /api/v1/hosts", s.admin(s.listHosts))
	mux.HandleFunc("GET /api/v1/hosts/{id}/report", s.admin(s.hostReport))
	mux.HandleFunc("POST /api/v1/hosts/{id}/revoke", s.admin(s.revokeHost))
	mux.HandleFunc("POST /api/v1/hosts/{id}/rotate", s.admin(s.requestRotation))
	mux.HandleFunc("GET /api/v1/sites/{id}/settings", s.admin(s.getSiteSettings))
	mux.HandleFunc("PUT /api/v1/sites/{id}/settings", s.admin(s.putSiteSettings))
	mux.HandleFunc("GET /api/v1/alerts", s.admin(s.listAlerts))
	mux.HandleFunc("POST /api/v1/alerts/{id}/{action}", s.admin(s.alertAction))
	mux.HandleFunc("POST /api/v1/notify/test", s.admin(s.notifyTest))

	// Portal.
	s.webRoutes(mux)
	return mux
}

// AgentHandler serves only the agent API and /healthz. Run it on its own
// listener to expose agents to the internet while the portal and admin API
// stay on an internal address.
func (s *Server) AgentHandler() http.Handler {
	mux := http.NewServeMux()
	s.agentRoutes(mux)
	return mux
}

func (s *Server) agentRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("POST "+api.PathEnroll, s.enroll)
	mux.HandleFunc("POST "+api.PathReport, s.agentAuth(maxReportBytes, s.reportSem, s.report))
	mux.HandleFunc("GET "+api.PathAgentConfig, s.agentAuth(0, nil, s.agentConfig))
	mux.HandleFunc("POST "+api.PathSBOM, s.agentAuth(maxSBOMBytes, s.sbomSem, s.sbom))
	mux.HandleFunc("POST "+api.PathRotate, s.agentAuth(maxSmallBody, nil, s.rotate))
}

// IssueEnrollToken creates a one-time enrollment token for a site and
// returns it in plain text. Only its hash is stored.
func IssueEnrollToken(ctx context.Context, st store.Store, siteID int64, ttl time.Duration, now time.Time) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = DefaultTokenTTL
	}
	token, err := auth.RandomToken(32)
	if err != nil {
		return "", time.Time{}, err
	}
	expires := now.Add(ttl).UTC()
	if err := st.CreateEnrollToken(ctx, siteID, auth.HashToken(token), expires, now); err != nil {
		return "", time.Time{}, err
	}
	return token, expires, nil
}

// --- helpers -------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, api.Error{Error: msg})
}

func readJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return false
	}
	return true
}

// agentAuth verifies the HMAC signature and passes the host and body on.
// limit 0 means the request has no body. Headers, timestamp and host are
// checked before the body is read, so unauthenticated clients cannot make
// the server buffer large bodies. sem, when set, caps how many requests to
// this endpoint are read and handled at once.
func (s *Server) agentAuth(limit int64, sem chan struct{}, next func(http.ResponseWriter, *http.Request, store.Host, []byte)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := auth.HostID(r)
		if _, err := auth.CheckHeaders(r, s.now()); err != nil {
			s.log.Warn("rejected agent request", "host", id, "err", err, "remote", s.clientIP(r))
			writeError(w, http.StatusUnauthorized, err.Error())
			return
		}
		host, err := s.store.GetHost(r.Context(), id)
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				s.log.Error("load host", "host", id, "err", err)
			}
			writeError(w, http.StatusUnauthorized, "unknown host")
			return
		}
		if host.Revoked {
			writeError(w, http.StatusForbidden, "host revoked")
			return
		}
		if sem != nil {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			default:
				w.Header().Set("Retry-After", "300")
				writeError(w, http.StatusServiceUnavailable, "busy, retry later")
				return
			}
		}
		var body []byte
		if limit > 0 {
			body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
			if err != nil {
				writeError(w, http.StatusRequestEntityTooLarge, "body too large or unreadable")
				return
			}
		}
		if err := auth.Verify(r, host.Secret, body, s.now()); err != nil {
			// After a rotation the agent switches to the pending secret;
			// the first request signed with it makes it current.
			if host.NextSecret == nil || auth.Verify(r, host.NextSecret, body, s.now()) != nil {
				s.log.Warn("rejected agent request", "host", id, "err", err, "remote", s.clientIP(r))
				writeError(w, http.StatusUnauthorized, err.Error())
				return
			}
			if err := s.store.PromoteSecret(r.Context(), id, s.now()); err != nil {
				s.log.Error("promote rotated secret", "host", id, "err", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			s.log.Info("agent secret rotated", "host", id)
			host.Secret, host.NextSecret, host.RotateRequested = host.NextSecret, nil, false
		}
		next(w, r, host, body)
	}
}

// admin authenticates the admin API with the bearer token or, so the API can
// be browsed from a logged-in browser, the portal session cookie. With the
// cookie, state-changing calls must come from the portal's own origin.
func (s *Server) admin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := s.clientIP(r)
		if s.logins.Blocked(ip) {
			writeError(w, http.StatusTooManyRequests, "too many failed attempts, try again later")
			return
		}
		if h := r.Header.Get("Authorization"); h != "" {
			got, ok := strings.CutPrefix(h, "Bearer ")
			if !ok || s.cfg.AdminToken == "" ||
				subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.AdminToken)) != 1 {
				s.logins.Fail(ip)
				s.log.Warn("admin API auth failed", "remote", ip)
				writeError(w, http.StatusUnauthorized, "admin token required")
				return
			}
			next(w, r)
			return
		}
		if s.validSession(r) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead && !strictSameOrigin(r) {
				writeError(w, http.StatusForbidden, "cross-origin request rejected")
				return
			}
			next(w, r)
			return
		}
		writeError(w, http.StatusUnauthorized, "admin token or portal session required")
	}
}

// --- handlers ------------------------------------------------------------

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": version.Version})
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	var req api.EnrollRequest
	if !readJSON(w, r, maxSmallBody, &req) {
		return
	}
	if req.Token == "" || req.Hostname == "" {
		writeError(w, http.StatusBadRequest, "token and hostname are required")
		return
	}
	if req.Kind != report.KindHAOS && req.Kind != report.KindLinux {
		writeError(w, http.StatusBadRequest, "unknown agent kind")
		return
	}
	id, err := auth.RandomToken(12)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	secretStr, err := auth.RandomToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	secret, _ := base64.RawURLEncoding.DecodeString(secretStr)

	host, err := s.store.Enroll(r.Context(), auth.HashToken(req.Token), store.Host{
		ID:           "h_" + id,
		Hostname:     req.Hostname,
		Kind:         req.Kind,
		AgentVersion: req.AgentVersion,
		Secret:       secret,
	}, s.now())
	if errors.Is(err, store.ErrTokenInvalid) {
		s.log.Warn("enrollment rejected", "hostname", req.Hostname, "remote", s.clientIP(r))
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if err != nil {
		s.log.Error("enroll", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.log.Info("host enrolled", "host", host.ID, "hostname", host.Hostname, "site", host.SiteID, "kind", host.Kind)
	writeJSON(w, http.StatusCreated, api.EnrollResponse{HostID: host.ID, Secret: secretStr})
}

func (s *Server) report(w http.ResponseWriter, r *http.Request, host store.Host, body []byte) {
	var rep report.Report
	if err := json.Unmarshal(body, &rep); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if err := rep.Validate(); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if rep.Agent.Kind != host.Kind {
		writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("agent kind %q does not match enrolled kind %q", rep.Agent.Kind, host.Kind))
		return
	}
	if err := s.store.SaveReport(r.Context(), host.ID, rep.Host.Hostname, rep.Agent.Version, s.now(), body); err != nil {
		s.log.Error("save report", "host", host.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.WriteHeader(http.StatusAccepted)
	// The sync outlives the request on purpose; it uses its own timeout.
	go s.syncHostByID(host.ID) //nolint:gosec // G118: intentional background work
}

func (s *Server) agentConfig(w http.ResponseWriter, _ *http.Request, host store.Host, _ []byte) {
	writeJSON(w, http.StatusOK, api.AgentConfig{
		IntervalSeconds: int(s.cfg.Interval.Seconds()),
		SBOMEnabled:     s.cfg.DTrack != nil,
		RotateSecret:    host.RotateRequested,
	})
}

// rotate issues a new secret to an agent. A retried call returns the same
// pending secret, so a lost response cannot lock the agent out.
func (s *Server) rotate(w http.ResponseWriter, r *http.Request, host store.Host, _ []byte) {
	secretStr, err := auth.RandomToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	secret, _ := base64.RawURLEncoding.DecodeString(secretStr)
	next, err := s.store.SetNextSecret(r.Context(), host.ID, secret)
	if err != nil {
		s.log.Error("rotate secret", "host", host.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, api.RotateResponse{Secret: base64.RawURLEncoding.EncodeToString(next)})
}

func (s *Server) requestRotation(w http.ResponseWriter, r *http.Request) {
	err := s.store.RequestRotation(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "host not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listSites(w http.ResponseWriter, r *http.Request) {
	sites, err := s.store.ListSites(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if sites == nil {
		sites = []store.Site{}
	}
	writeJSON(w, http.StatusOK, sites)
}

func (s *Server) createSite(w http.ResponseWriter, r *http.Request) {
	var req api.CreateSiteRequest
	if !readJSON(w, r, maxSmallBody, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	site, err := s.store.CreateSite(r.Context(), strings.TrimSpace(req.Name), s.now())
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, site)
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	siteID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid site id")
		return
	}
	var req api.CreateTokenRequest
	if r.ContentLength != 0 && !readJSON(w, r, maxSmallBody, &req) {
		return
	}
	token, expires, err := IssueEnrollToken(r.Context(), s.store, siteID, time.Duration(req.TTLHours)*time.Hour, s.now())
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "site not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, api.CreateTokenResponse{Token: token, ExpiresAt: expires})
}

func (s *Server) listHosts(w http.ResponseWriter, r *http.Request) {
	hosts, err := s.store.ListHosts(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if hosts == nil {
		hosts = []store.HostSummary{}
	}
	writeJSON(w, http.StatusOK, hosts)
}

func (s *Server) hostReport(w http.ResponseWriter, r *http.Request) {
	raw, _, err := s.store.LatestReport(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no report")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

func (s *Server) revokeHost(w http.ResponseWriter, r *http.Request) {
	err := s.store.RevokeHost(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "host not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
