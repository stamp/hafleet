package server

import (
	"context"
	"crypto/subtle"
	"embed"
	"errors"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/stamp/hafleet/internal/auth"
	"github.com/stamp/hafleet/internal/report"
	"github.com/stamp/hafleet/internal/server/status"
	"github.com/stamp/hafleet/internal/server/store"
	"github.com/stamp/hafleet/internal/version"
)

//go:embed web/templates/*.html
var templateFS embed.FS

//go:embed web/static
var staticFS embed.FS

const (
	sessionCookie = "hafleet_session"
	sessionTTL    = 7 * 24 * time.Hour
	// kvSessionGen is bumped by "log out everywhere"; it is part of the
	// session signing key, so every earlier cookie stops working.
	kvSessionGen = "portal:session-gen"
)

var templates = template.Must(template.New("").Funcs(template.FuncMap{
	"level": func(l status.Level) string { return l.String() },
	"ts": func(t *time.Time) string {
		if t == nil || t.IsZero() {
			return "–"
		}
		return t.UTC().Format("2006-01-02 15:04 UTC")
	},
	"rfc3339": func(s string) string {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return "unknown"
		}
		return t.UTC().Format("2006-01-02 15:04 UTC")
	},
	"extra": func(c report.Component, k string) string { return c.Extra[k] },
	"lvl":   func(n int) status.Level { return status.Level(n) },
	"ptr":   func(t time.Time) *time.Time { return &t },
	"vulnurl": func(id string) string {
		switch {
		case strings.HasPrefix(id, "CVE-"):
			return "https://nvd.nist.gov/vuln/detail/" + id
		case strings.HasPrefix(id, "GHSA-"):
			return "https://github.com/advisories/" + id
		}
		return "https://osv.dev/vulnerability/" + id
	},
	"sevclass": func(sev string) string {
		switch strings.ToUpper(sev) {
		case "CRITICAL":
			return "crit"
		case "HIGH":
			return "warn"
		}
		return "info"
	},
	"dict": func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	},
	"silenced": func(a store.Alert, now time.Time) bool {
		return a.AckedAt != nil || (a.SnoozedUntil != nil && now.Before(*a.SnoozedUntil))
	},
	"join":   strings.Join,
	"plural": plural,
	"secs":   func(n int) string { return status.Age(time.Duration(n) * time.Second) },
	"add":    func(a, b int) int { return a + b },
	"ternary": func(c bool, a, b string) string {
		if c {
			return a
		}
		return b
	},
	"since": since,
	"axis": func(now time.Time) map[string]string {
		start := now.Add(-timelineDays * 24 * time.Hour)
		return map[string]string{
			"Start": start.Format("2 Jan"),
			"Mid1":  start.Add(timelineDays * 24 * time.Hour / 3).Format("2 Jan"),
			"Mid2":  start.Add(timelineDays * 24 * time.Hour * 2 / 3).Format("2 Jan"),
		}
	},
}).ParseFS(templateFS, "web/templates/*.html"))

func (s *Server) webRoutes(mux *http.ServeMux) {
	static, _ := fs.Sub(staticFS, "web/static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("POST /logout-all", s.session(s.sameOrigin(s.logoutAll)))
	mux.HandleFunc("POST /login/passkey/begin", s.passkeyLoginBegin)
	mux.HandleFunc("POST /login/passkey/finish", s.passkeyLoginFinish)
	mux.HandleFunc("GET "+PathLoginLink+"{token}", s.loginLinkPage)
	mux.HandleFunc("POST "+PathLoginLink+"{token}", s.sameOrigin(s.loginLinkUse))
	mux.HandleFunc("GET /account", s.session(s.accountPage))
	mux.HandleFunc("POST /account/passkeys/begin", s.session(s.passkeyRegisterBegin))
	mux.HandleFunc("POST /account/passkeys/finish", s.session(s.passkeyRegisterFinish))
	mux.HandleFunc("POST /account/passkeys/{id}/delete", s.session(s.sameOrigin(s.passkeyDeleteForm)))
	mux.HandleFunc("POST /settings/users", s.session(s.sameOrigin(s.userCreateForm)))
	mux.HandleFunc("POST /settings/users/{id}/{action}", s.session(s.sameOrigin(s.userForm)))
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/static/favicon.ico", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /{$}", s.session(s.fleetPage))
	mux.HandleFunc("GET /versions", s.session(s.versionsPage))
	mux.HandleFunc("GET /alerts", s.session(s.alertsPage))
	mux.HandleFunc("GET /vulnerabilities", s.session(s.vulnsPage))
	mux.HandleFunc("GET /settings", s.session(s.settingsPage))
	mux.HandleFunc("GET /hosts/new", s.session(s.addHostPage))
	mux.HandleFunc("POST /hosts/new", s.session(s.sameOrigin(s.addHostForm)))
	mux.HandleFunc("GET /hosts/new/{tid}", s.session(s.addHostDonePage))
	mux.HandleFunc("GET /hosts/{id}", s.session(s.hostPage))
	mux.HandleFunc("POST /hosts/{id}", s.session(s.sameOrigin(s.hostEditForm)))
	mux.HandleFunc("POST /alerts/{id}/{action}", s.session(s.sameOrigin(s.alertForm)))
	mux.HandleFunc("POST /hosts/{id}/rotate", s.session(s.sameOrigin(s.hostAction)))
	mux.HandleFunc("POST /hosts/{id}/revoke", s.session(s.sameOrigin(s.hostAction)))
	mux.HandleFunc("POST /settings/tags", s.session(s.sameOrigin(s.tagForm)))
	mux.HandleFunc("POST /settings/tags/{id}/{action}", s.session(s.sameOrigin(s.tagForm)))
	mux.HandleFunc("POST /settings/tokens/{tid}/delete", s.session(s.sameOrigin(s.tokenDeleteForm)))
}

// --- sessions --------------------------------------------------------------

func (s *Server) session(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		me, ok := s.sessionFrom(r)
		if !ok {
			target := "/login"
			if r.URL.Query().Has("login") {
				// The login just set the cookie, but it did not come back:
				// the browser dropped a Secure cookie on plain HTTP.
				target = "/login?e=cookie"
			}
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, me)))
	}
}

// sameOrigin rejects form posts from other sites. The SameSite=Lax cookie
// already keeps cross-site posts unauthenticated; this is a second check.
func (s *Server) sameOrigin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" {
			origin = r.Header.Get("Referer")
		}
		if origin != "" {
			u, err := url.Parse(origin)
			if err != nil || u.Host != r.Host {
				http.Error(w, "cross-origin request rejected", http.StatusForbidden)
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) render(w http.ResponseWriter, name string, data any) {
	s.renderStatus(w, http.StatusOK, name, data)
}

func (s *Server) renderStatus(w http.ResponseWriter, code int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if w.Header().Get("Referrer-Policy") == "" {
		w.Header().Set("Referrer-Policy", "same-origin")
	}
	w.WriteHeader(code)
	if err := templates.ExecuteTemplate(w, name, data); err != nil {
		s.log.Error("render", "template", name, "err", err)
	}
}

// page renders a portal page with the data every page needs: title, the
// active menu entry and the open alert count for the menu badge.
func (s *Server) page(w http.ResponseWriter, r *http.Request, tmpl, title, nav string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	data["Title"], data["Nav"], data["Version"] = title, nav, version.Version
	if me, ok := userFrom(r.Context()); ok {
		data["Me"] = me
	}
	if _, ok := data["Now"]; !ok {
		data["Now"] = s.now()
	}
	n, crit := s.activeAlertCount(r.Context())
	data["AlertCount"], data["AlertCrit"] = n, crit
	s.render(w, tmpl, data)
}

// activeAlertCount counts open alerts that are not silenced, on hosts
// that are not revoked.
func (s *Server) activeAlertCount(ctx context.Context) (n int, crit bool) {
	open, err := s.store.ListAlerts(ctx, store.AlertFilter{OpenOnly: true})
	if err != nil {
		return 0, false
	}
	now := s.now()
	for _, a := range open {
		if a.AckedAt != nil || (a.SnoozedUntil != nil && now.Before(*a.SnoozedUntil)) {
			continue
		}
		n++
		crit = crit || a.Level >= int(status.Crit)
	}
	return n, crit
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if s.validSession(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	e := r.URL.Query().Get("e")
	s.render(w, "login.html", map[string]any{
		"Version":    version.Version,
		"Error":      e == "1",
		"Limited":    e == "limit",
		"Cookie":     e == "cookie",
		"Passkeys":   s.PasskeysEnabled(),
		"TokenLogin": !s.cfg.DisableTokenLogin,
	})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxSmallBody)
	ip := s.clientIP(r)
	if s.logins.Blocked(ip) {
		s.log.Warn("portal login blocked", "remote", ip)
		http.Redirect(w, r, "/login?e=limit", http.StatusSeeOther)
		return
	}
	if s.cfg.DisableTokenLogin {
		http.Error(w, "logging in with the admin token is turned off; use a passkey or a login link", http.StatusForbidden)
		return
	}
	token := r.PostFormValue("token")
	if s.cfg.AdminToken == "" || subtle.ConstantTimeCompare([]byte(token), []byte(s.cfg.AdminToken)) != 1 {
		s.logins.Fail(ip)
		s.log.Warn("portal login failed", "remote", ip)
		time.Sleep(time.Second) // slow down guessing
		http.Redirect(w, r, "/login?e=1", http.StatusSeeOther)
		return
	}
	s.logins.Reset(ip)
	s.startSession(w, r, 0)
	s.log.Info("portal login", "method", "admin token", "remote", ip)
	http.Redirect(w, r, "/?login", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: see login
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: !s.cfg.InsecureCookies, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// logoutAll invalidates every session cookie, including this one.
func (s *Server) logoutAll(w http.ResponseWriter, r *http.Request) {
	gen, err := auth.RandomToken(16)
	if err == nil {
		err = s.store.SetKV(r.Context(), kvSessionGen, []byte(gen), s.now())
	}
	if err != nil {
		s.log.Error("log out everywhere", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.log.Info("all portal sessions invalidated", "remote", s.clientIP(r))
	s.logout(w, r)
}

// --- pages -----------------------------------------------------------------

type hostRow struct {
	Host          store.HostSummary
	Report        *report.Report
	Status        status.Host
	Received      time.Time
	Thresholds    status.Thresholds
	Vulns         []status.Vuln
	RemoteDigests map[string]string
}

func (s *Server) alertForm(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid alert id", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSmallBody)
	if _, code, err := s.doAlertAction(r, id, r.PathValue("action"), r.PostFormValue("d")); err != nil {
		http.Error(w, err.Error(), code)
		return
	}
	back := r.PostFormValue("back")
	if !strings.HasPrefix(back, "/") || strings.HasPrefix(back, "//") {
		back = "/alerts"
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

type vulnRow struct {
	Vuln  status.Vuln
	Where []string
	Hosts []store.HostSummary
}

func (s *Server) vulnsPage(w http.ResponseWriter, r *http.Request) {
	hosts, err := s.store.ListHosts(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	all := r.URL.Query().Get("all") != ""
	rows := map[string]*vulnRow{}
	for _, h := range hosts {
		if h.Revoked {
			continue
		}
		row := s.evaluate(r.Context(), h)
		seen := map[string]bool{}
		for _, v := range row.Vulns {
			sev := strings.ToUpper(v.Severity)
			if !all && sev != "CRITICAL" && sev != "HIGH" {
				continue
			}
			key := v.ID + "|" + v.Component + "|" + v.Version
			vr, ok := rows[key]
			if !ok {
				vr = &vulnRow{Vuln: v}
				rows[key] = vr
			}
			if !slices.Contains(vr.Where, v.Where) {
				vr.Where = append(vr.Where, v.Where)
			}
			if !seen[key] {
				seen[key] = true
				vr.Hosts = append(vr.Hosts, h)
			}
		}
	}
	list := make([]*vulnRow, 0, len(rows))
	for _, v := range rows {
		list = append(list, v)
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].Vuln.CVSS != list[j].Vuln.CVSS {
			return list[i].Vuln.CVSS > list[j].Vuln.CVSS
		}
		return list[i].Vuln.ID < list[j].Vuln.ID
	})
	s.page(w, r, "vulns.html", "Vulnerabilities", "vulns", map[string]any{
		"Rows": list, "All": all, "Enabled": s.cfg.DTrack != nil,
	})
}

// hostAction handles the rotate and revoke buttons on the host page.
func (s *Server) hostAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var err error
	switch {
	case strings.HasSuffix(r.URL.Path, "/rotate"):
		err = s.store.RequestRotation(r.Context(), id)
	case strings.HasSuffix(r.URL.Path, "/revoke"):
		err = s.store.RevokeHost(r.Context(), id)
		if err == nil {
			go s.syncHostByID(id) //nolint:gosec // G118: closes the host's alerts in the background
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/hosts/"+id, http.StatusSeeOther)
}
