package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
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
	"since": func(now, t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		if a := status.Age(now.Sub(t)); a != "now" {
			return a + " ago"
		}
		return "just now"
	},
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
	"join": strings.Join,
}).ParseFS(templateFS, "web/templates/*.html"))

func (s *Server) webRoutes(mux *http.ServeMux) {
	static, _ := fs.Sub(staticFS, "web/static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("POST /logout-all", s.session(s.sameOrigin(s.logoutAll)))
	mux.HandleFunc("GET /{$}", s.session(s.overview))
	mux.HandleFunc("GET /hosts/{id}", s.session(s.hostPage))
	mux.HandleFunc("GET /alerts", s.session(s.alertsPage))
	mux.HandleFunc("GET /vulnerabilities", s.session(s.vulnsPage))
	mux.HandleFunc("POST /alerts/{id}/{action}", s.session(s.sameOrigin(s.alertForm)))
	mux.HandleFunc("POST /hosts/{id}/rotate", s.session(s.sameOrigin(s.hostAction)))
	mux.HandleFunc("POST /hosts/{id}/revoke", s.session(s.sameOrigin(s.hostAction)))
	mux.HandleFunc("GET /sites", s.session(s.sitesPage))
	mux.HandleFunc("POST /sites", s.session(s.sameOrigin(s.siteCreateForm)))
	mux.HandleFunc("POST /sites/{id}/rename", s.session(s.sameOrigin(s.siteRenameForm)))
	mux.HandleFunc("POST /sites/{id}/tokens", s.session(s.sameOrigin(s.siteTokenForm)))
	mux.HandleFunc("POST /sites/{id}/tokens/{tid}/delete", s.session(s.sameOrigin(s.siteTokenDeleteForm)))
}

// --- sessions --------------------------------------------------------------

func (s *Server) sessionGen(ctx context.Context) string {
	b, err := s.store.GetKV(ctx, kvSessionGen)
	if err != nil {
		return "0"
	}
	return string(b)
}

func (s *Server) signSession(exp time.Time, gen string) string {
	key := sha256.Sum256([]byte("hafleet-session:" + gen + ":" + s.cfg.AdminToken))
	e := strconv.FormatInt(exp.Unix(), 10)
	m := hmac.New(sha256.New, key[:])
	m.Write([]byte("session:" + e))
	return e + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (s *Server) validSession(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	if err != nil || s.cfg.AdminToken == "" {
		return false
	}
	e, _, ok := strings.Cut(c.Value, ".")
	if !ok {
		return false
	}
	exp, err := strconv.ParseInt(e, 10, 64)
	if err != nil || s.now().Unix() > exp {
		return false
	}
	return hmac.Equal([]byte(c.Value), []byte(s.signSession(time.Unix(exp, 0), s.sessionGen(r.Context()))))
}

func (s *Server) session(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.validSession(r) {
			target := "/login"
			if r.URL.Query().Has("login") {
				// The login just set the cookie, but it did not come back:
				// the browser dropped a Secure cookie on plain HTTP.
				target = "/login?e=cookie"
			}
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
		next(w, r)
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
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if err := templates.ExecuteTemplate(w, name, data); err != nil {
		s.log.Error("render", "template", name, "err", err)
	}
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if s.validSession(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	e := r.URL.Query().Get("e")
	s.render(w, "login.html", map[string]any{
		"Version": version.Version,
		"Error":   e == "1",
		"Limited": e == "limit",
		"Cookie":  e == "cookie",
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
	token := r.PostFormValue("token")
	if s.cfg.AdminToken == "" || subtle.ConstantTimeCompare([]byte(token), []byte(s.cfg.AdminToken)) != 1 {
		s.logins.Fail(ip)
		s.log.Warn("portal login failed", "remote", ip)
		time.Sleep(time.Second) // slow down guessing
		http.Redirect(w, r, "/login?e=1", http.StatusSeeOther)
		return
	}
	s.logins.Reset(ip)
	exp := s.now().Add(sessionTTL)
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure is on unless explicitly disabled for plain-HTTP testing
		Name: sessionCookie, Value: s.signSession(exp, s.sessionGen(r.Context())), Path: "/", Expires: exp,
		HttpOnly: true, Secure: !s.cfg.InsecureCookies, SameSite: http.SameSiteLaxMode,
	})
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
	Host       store.HostSummary
	Report     *report.Report
	Status     status.Host
	Received   time.Time
	Thresholds status.Thresholds
	Vulns      []status.Vuln
}

func (s *Server) loadHost(r *http.Request, h store.HostSummary) hostRow {
	return s.evaluate(r.Context(), h)
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	hosts, err := s.store.ListHosts(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	rows := make([]hostRow, 0, len(hosts))
	counts := map[string]int{}
	for _, h := range hosts {
		row := s.loadHost(r, h)
		counts[row.Status.Worst("").String()]++
		rows = append(rows, row)
	}
	// Worst first, then by site and hostname.
	sort.SliceStable(rows, func(i, j int) bool {
		wi, wj := rows[i].Status.Worst(""), rows[j].Status.Worst("")
		if wi != wj {
			return wi > wj
		}
		if rows[i].Host.SiteName != rows[j].Host.SiteName {
			return rows[i].Host.SiteName < rows[j].Host.SiteName
		}
		return rows[i].Host.Hostname < rows[j].Host.Hostname
	})
	s.render(w, "overview.html", map[string]any{
		"Rows": rows, "Counts": counts, "Now": s.now(), "Version": version.Version,
		"Areas": []status.Area{status.AreaOnline, status.AreaUpdates, status.AreaBackup, status.AreaHealth},
	})
}

func (s *Server) hostPage(w http.ResponseWriter, r *http.Request) {
	h, err := s.store.GetHost(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	siteName := ""
	if sites, err := s.store.ListSites(r.Context()); err == nil {
		for _, st := range sites {
			if st.ID == h.SiteID {
				siteName = st.Name
			}
		}
	}
	row := s.loadHost(r, store.HostSummary{Host: h, SiteName: siteName})

	groups := map[string][]report.Component{}
	if row.Report != nil {
		for _, c := range row.Report.Components {
			groups[c.Type] = append(groups[c.Type], c)
		}
	}
	byKey := map[string]store.Alert{}
	if open, err := s.store.ListAlerts(r.Context(), store.AlertFilter{HostID: h.ID, OpenOnly: true}); err == nil {
		for _, a := range open {
			byKey[a.Key] = a
		}
	}
	var rawJSON string
	if row.Report != nil {
		b, _ := json.MarshalIndent(row.Report, "", "  ")
		rawJSON = string(b)
	}
	s.render(w, "host.html", map[string]any{
		"Row": row, "Now": s.now(), "Version": version.Version, "Groups": groups, "Raw": rawJSON, "Alerts": byKey,
	})
}

type alertRow struct {
	Alert store.Alert
	Host  store.HostSummary
}

func (s *Server) alertsPage(w http.ResponseWriter, r *http.Request) {
	hosts, err := s.store.ListHosts(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	byID := map[string]store.HostSummary{}
	for _, h := range hosts {
		byID[h.ID] = h
	}
	list, err := s.store.ListAlerts(r.Context(), store.AlertFilter{ClosedSince: s.now().Add(-7 * 24 * time.Hour), Limit: 500})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var open, closed []alertRow
	for _, a := range list {
		row := alertRow{Alert: a, Host: byID[a.HostID]}
		if a.ClosedAt == nil {
			open = append(open, row)
		} else {
			closed = append(closed, row)
		}
	}
	sort.SliceStable(open, func(i, j int) bool { return open[i].Alert.Level > open[j].Alert.Level })
	s.render(w, "alerts.html", map[string]any{"Open": open, "Closed": closed, "Now": s.now(), "Version": version.Version})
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
	s.render(w, "vulns.html", map[string]any{
		"Rows": list, "All": all, "Enabled": s.cfg.DTrack != nil, "Version": version.Version,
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
