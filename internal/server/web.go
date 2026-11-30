package server

import (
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
	"sort"
	"strconv"
	"strings"
	"time"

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
	sessionTTL    = 30 * 24 * time.Hour
)

var templates = template.Must(template.New("").Funcs(template.FuncMap{
	"level": func(l status.Level) string { return l.String() },
	"since": func(now, t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return status.Age(now.Sub(t)) + " ago"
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
	"join":  strings.Join,
}).ParseFS(templateFS, "web/templates/*.html"))

func (s *Server) webRoutes(mux *http.ServeMux) {
	static, _ := fs.Sub(staticFS, "web/static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /{$}", s.session(s.overview))
	mux.HandleFunc("GET /hosts/{id}", s.session(s.hostPage))
}

// --- sessions --------------------------------------------------------------

func (s *Server) sessionKey() []byte {
	sum := sha256.Sum256([]byte("hafleet-session:" + s.cfg.AdminToken))
	return sum[:]
}

func (s *Server) signSession(exp time.Time) string {
	e := strconv.FormatInt(exp.Unix(), 10)
	m := hmac.New(sha256.New, s.sessionKey())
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
	return hmac.Equal([]byte(c.Value), []byte(s.signSession(time.Unix(exp, 0))))
}

func (s *Server) session(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.validSession(r) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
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
	s.render(w, "login.html", map[string]any{"Version": version.Version, "Error": r.URL.Query().Get("e") != ""})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxSmallBody)
	token := r.PostFormValue("token")
	if s.cfg.AdminToken == "" || subtle.ConstantTimeCompare([]byte(token), []byte(s.cfg.AdminToken)) != 1 {
		s.log.Warn("portal login failed", "remote", r.RemoteAddr)
		time.Sleep(time.Second) // slow down guessing
		http.Redirect(w, r, "/login?e=1", http.StatusSeeOther)
		return
	}
	exp := s.now().Add(sessionTTL)
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure is on unless explicitly disabled for plain-HTTP testing
		Name: sessionCookie, Value: s.signSession(exp), Path: "/", Expires: exp,
		HttpOnly: true, Secure: !s.cfg.InsecureCookies, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: see login
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: !s.cfg.InsecureCookies, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// --- pages -----------------------------------------------------------------

type hostRow struct {
	Host     store.HostSummary
	Report   *report.Report
	Status   status.Host
	Received time.Time
}

func (s *Server) loadHost(r *http.Request, h store.HostSummary) hostRow {
	row := hostRow{Host: h}
	raw, received, err := s.store.LatestReport(r.Context(), h.ID)
	if err == nil {
		var rep report.Report
		if json.Unmarshal(raw, &rep) == nil {
			row.Report, row.Received = &rep, received
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		s.log.Error("load report", "host", h.ID, "err", err)
	}
	row.Status = status.Evaluate(row.Report, row.Received, s.now())
	if h.Revoked {
		row.Status.Checks = append(row.Status.Checks, status.Check{Area: status.AreaOnline, Key: "revoked", Level: status.Info, Title: "Host revoked"})
	}
	return row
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
	var rawJSON string
	if row.Report != nil {
		b, _ := json.MarshalIndent(row.Report, "", "  ")
		rawJSON = string(b)
	}
	s.render(w, "host.html", map[string]any{
		"Row": row, "Now": s.now(), "Version": version.Version, "Groups": groups, "Raw": rawJSON,
	})
}
