package server

import (
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/stamp/hafleet/internal/api"
	"github.com/stamp/hafleet/internal/server/store"
	"github.com/stamp/hafleet/internal/version"
)

// tokenTTLs are the validity choices offered in the portal.
var tokenTTLs = []struct {
	Hours int
	Label string
}{{1, "1 hour"}, {24, "24 hours"}, {24 * 7, "7 days"}, {24 * 30, "30 days"}}

type siteView struct {
	Site   store.Site
	Hosts  []store.HostSummary
	Tokens []store.EnrollToken
}

type newToken struct {
	SiteID   int64
	SiteName string
	Token    string
	Expires  time.Time
}

// agentURL is the address agents should be configured with.
func (s *Server) agentURL(r *http.Request) string {
	if s.cfg.AgentURL != "" {
		return strings.TrimRight(s.cfg.AgentURL, "/")
	}
	if s.cfg.Alerts.PublicURL != "" {
		return strings.TrimRight(s.cfg.Alerts.PublicURL, "/")
	}
	scheme := "https"
	if r.TLS == nil && s.cfg.InsecureCookies {
		scheme = "http"
	}
	return scheme + "://" + r.Host
}

func (s *Server) sitesPage(w http.ResponseWriter, r *http.Request) {
	s.renderSites(w, r, nil, "")
}

func (s *Server) renderSites(w http.ResponseWriter, r *http.Request, tok *newToken, errMsg string) {
	ctx := r.Context()
	sites, err := s.store.ListSites(ctx)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	hosts, err := s.store.ListHosts(ctx)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	views := make([]siteView, 0, len(sites))
	for _, site := range sites {
		v := siteView{Site: site}
		for _, h := range hosts {
			if h.SiteID == site.ID && !h.Revoked {
				v.Hosts = append(v.Hosts, h)
			}
		}
		if v.Tokens, err = s.store.ListEnrollTokens(ctx, site.ID, s.now()); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		views = append(views, v)
	}
	if errMsg != "" {
		w.WriteHeader(http.StatusBadRequest)
	}
	s.render(w, "sites.html", map[string]any{
		"Sites": views, "New": tok, "Error": errMsg, "TTLs": tokenTTLs,
		"AgentURL": s.agentURL(r), "Now": s.now(), "Version": version.Version,
	})
}

func siteNameError(err error) string {
	if errors.Is(err, store.ErrConflict) {
		return "A site with that name already exists."
	}
	return ""
}

func (s *Server) siteCreateForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxSmallBody)
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" {
		s.renderSites(w, r, nil, "Enter a name for the site.")
		return
	}
	if _, err := s.store.CreateSite(r.Context(), name, s.now()); err != nil {
		if msg := siteNameError(err); msg != "" {
			s.renderSites(w, r, nil, msg)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/sites", http.StatusSeeOther)
}

func (s *Server) siteRenameForm(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSmallBody)
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" {
		s.renderSites(w, r, nil, "Enter a name for the site.")
		return
	}
	switch err := s.store.RenameSite(r.Context(), id, name); {
	case errors.Is(err, store.ErrNotFound):
		http.NotFound(w, r)
	case errors.Is(err, store.ErrConflict):
		s.renderSites(w, r, nil, siteNameError(err))
	case err != nil:
		http.Error(w, "internal error", http.StatusInternalServerError)
	default:
		http.Redirect(w, r, "/sites", http.StatusSeeOther)
	}
}

// siteTokenForm creates an enrollment token and shows it once. The page is
// rendered directly (no redirect) so the token never ends up in a URL.
func (s *Server) siteTokenForm(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSmallBody)
	hours, _ := strconv.Atoi(r.PostFormValue("ttl_hours"))
	valid := false
	for _, t := range tokenTTLs {
		valid = valid || t.Hours == hours
	}
	if !valid {
		hours = 24
	}
	token, expires, err := IssueEnrollToken(r.Context(), s.store, id, time.Duration(hours)*time.Hour, s.now())
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	name := ""
	if sites, err := s.store.ListSites(r.Context()); err == nil {
		for _, site := range sites {
			if site.ID == id {
				name = site.Name
			}
		}
	}
	s.log.Info("enrollment token created", "site", id, "expires", expires, "remote", s.clientIP(r))
	w.Header().Set("Cache-Control", "no-store")
	s.renderSites(w, r, &newToken{SiteID: id, SiteName: name, Token: token, Expires: expires}, "")
}

func (s *Server) siteTokenDeleteForm(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	hash, herr := hex.DecodeString(r.PathValue("tid"))
	if err != nil || herr != nil {
		http.NotFound(w, r)
		return
	}
	switch err := s.store.DeleteEnrollToken(r.Context(), id, hash); {
	case errors.Is(err, store.ErrNotFound):
		http.NotFound(w, r)
	case err != nil:
		http.Error(w, "internal error", http.StatusInternalServerError)
	default:
		http.Redirect(w, r, "/sites", http.StatusSeeOther)
	}
}

// --- admin API -------------------------------------------------------------

func (s *Server) renameSite(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid site id")
		return
	}
	var req api.CreateSiteRequest
	if !readJSON(w, r, maxSmallBody, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	switch err := s.store.RenameSite(r.Context(), id, name); {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "site not found")
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid site id")
		return
	}
	toks, err := s.store.ListEnrollTokens(r.Context(), id, s.now())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if toks == nil {
		toks = []store.EnrollToken{}
	}
	writeJSON(w, http.StatusOK, toks)
}

func (s *Server) deleteToken(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	hash, herr := hex.DecodeString(r.PathValue("tid"))
	if err != nil || herr != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	switch err := s.store.DeleteEnrollToken(r.Context(), id, hash); {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "token not found")
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// strictSameOrigin requires an Origin or Referer header that matches the
// request host. Used for state-changing API calls authenticated by cookie,
// where a missing header is not good enough.
func strictSameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = r.Header.Get("Referer")
	}
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host == r.Host
}
