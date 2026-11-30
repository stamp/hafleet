package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"text/template"
	"time"

	"github.com/stamp/hafleet/internal/api"
	"github.com/stamp/hafleet/internal/auth"
	"github.com/stamp/hafleet/internal/server/status"
	"github.com/stamp/hafleet/internal/server/store"
	"github.com/stamp/hafleet/internal/version"
)

// thresholds returns a host's effective thresholds: the defaults with each
// of its tags' overrides applied in tag-name order.
func (s *Server) thresholds(ctx context.Context, h store.Host) status.Thresholds {
	if len(h.Tags) == 0 {
		return status.Defaults
	}
	tags, err := s.store.ListTags(ctx)
	if err != nil {
		s.log.Warn("load tags", "err", err)
		return status.Defaults
	}
	ids := map[string]int64{}
	for _, t := range tags {
		ids[t.Name] = t.ID
	}
	var overrides [][]byte
	for _, name := range h.Tags { // sorted
		if id, ok := ids[name]; ok {
			if b, err := s.store.TagSettings(ctx, id); err == nil && len(b) > 0 {
				overrides = append(overrides, b)
			}
		}
	}
	th, err := status.MergeAll(overrides...)
	if err != nil {
		s.log.Warn("invalid tag settings skipped", "host", h.ID, "err", err)
	}
	return th
}

// tagView is a tag with the number of hosts carrying it.
type tagView struct {
	store.Tag
	Hosts int `json:"hosts"`
}

func (s *Server) tagViews(ctx context.Context) ([]tagView, error) {
	tags, err := s.store.ListTags(ctx)
	if err != nil {
		return nil, err
	}
	hosts, err := s.store.ListHosts(ctx)
	if err != nil {
		return nil, err
	}
	count := map[string]int{}
	for _, h := range hosts {
		if h.Revoked {
			continue
		}
		for _, t := range h.Tags {
			count[t]++
		}
	}
	out := make([]tagView, 0, len(tags))
	for _, t := range tags {
		out = append(out, tagView{Tag: t, Hosts: count[t.Name]})
	}
	return out, nil
}

func (s *Server) listTags(w http.ResponseWriter, r *http.Request) {
	tags, err := s.tagViews(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, tags)
}

func (s *Server) createTag(w http.ResponseWriter, r *http.Request) {
	var req api.CreateTagRequest
	if !readJSON(w, r, maxSmallBody, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	tag, err := s.store.CreateTag(r.Context(), name, s.now())
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, tag)
}

func (s *Server) renameTag(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tag id")
		return
	}
	var req api.CreateTagRequest
	if !readJSON(w, r, maxSmallBody, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	switch err := s.store.RenameTag(r.Context(), id, name); {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "tag not found")
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) deleteTag(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tag id")
		return
	}
	switch err := s.store.DeleteTag(r.Context(), id); {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "tag not found")
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

type tagSettingsResponse struct {
	Overrides json.RawMessage   `json:"overrides"`
	Effective status.Thresholds `json:"effective"`
	Defaults  status.Thresholds `json:"defaults"`
}

func (s *Server) getTagSettings(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tag id")
		return
	}
	b, err := s.store.TagSettings(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "tag not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(b) == 0 {
		b = []byte("{}")
	}
	eff, _ := status.Merge(b)
	writeJSON(w, http.StatusOK, tagSettingsResponse{Overrides: b, Effective: eff, Defaults: status.Defaults})
}

// putTagSettings replaces a tag's overrides. Fields left out use the
// defaults; {} resets everything.
func (s *Server) putTagSettings(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tag id")
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSmallBody))
	if err != nil {
		writeError(w, http.StatusBadRequest, "body too large")
		return
	}
	eff, err := status.Merge(b)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.SetTagSettings(r.Context(), id, b, s.now()); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "tag not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	go s.SyncAll(context.WithoutCancel(r.Context())) //nolint:gosec // G118: thresholds changed, re-evaluate in the background
	writeJSON(w, http.StatusOK, tagSettingsResponse{Overrides: b, Effective: eff, Defaults: status.Defaults})
}

func (s *Server) updateHost(w http.ResponseWriter, r *http.Request) {
	var req api.UpdateHostRequest
	if !readJSON(w, r, maxSmallBody, &req) {
		return
	}
	if err := s.applyHostUpdate(r.Context(), r.PathValue("id"), req); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "host not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h, _ := s.store.GetHost(r.Context(), r.PathValue("id"))
	writeJSON(w, http.StatusOK, h)
}

func (s *Server) applyHostUpdate(ctx context.Context, id string, req api.UpdateHostRequest) error {
	if req.Name != nil {
		if err := s.store.SetHostName(ctx, id, strings.TrimSpace(*req.Name)); err != nil {
			return err
		}
	}
	if req.Tags != nil {
		if err := s.store.SetHostTags(ctx, id, *req.Tags, s.now()); err != nil {
			return err
		}
	}
	go s.syncHostByID(id) //nolint:gosec // G118: name or thresholds may have changed
	return nil
}

func (s *Server) hostEvents(w http.ResponseWriter, r *http.Request) {
	since := s.now().Add(-14 * 24 * time.Hour)
	if v := r.URL.Query().Get("since"); v != "" {
		d, err := status.ParseDuration(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		since = s.now().Add(-d)
	}
	ev, err := s.store.ListEvents(r.Context(), r.PathValue("id"), since)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if ev == nil {
		ev = []store.Event{}
	}
	writeJSON(w, http.StatusOK, ev)
}

// --- enrollment tokens and onboarding links --------------------------------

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

func (s *Server) issueToken(r *http.Request, req api.CreateTokenRequest) (api.CreateTokenResponse, error) {
	ttl := time.Duration(req.TTLHours) * time.Hour
	token, expires, err := IssueEnrollToken(r.Context(), s.store, req.Name, req.Tags, ttl, s.now())
	if err != nil {
		return api.CreateTokenResponse{}, err
	}
	s.log.Info("enrollment token created", "name", req.Name, "tags", req.Tags, "expires", expires, "remote", s.clientIP(r))
	return api.CreateTokenResponse{
		ID: hex.EncodeToString(auth.HashToken(token)), Token: token,
		Link: api.EnrollLink(s.agentURL(r), token), ExpiresAt: expires,
	}, nil
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	var req api.CreateTokenRequest
	if r.ContentLength != 0 && !readJSON(w, r, maxSmallBody, &req) {
		return
	}
	resp, err := s.issueToken(r, req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	toks, err := s.store.ListEnrollTokens(r.Context(), s.now())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if toks == nil {
		toks = []store.EnrollToken{}
	}
	writeJSON(w, http.StatusOK, toks)
}

// getToken reports a token's state; the onboarding page polls it to see
// when the agent has enrolled.
func (s *Server) getToken(w http.ResponseWriter, r *http.Request) {
	hash, err := hex.DecodeString(r.PathValue("tid"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	tok, err := s.store.GetEnrollToken(r.Context(), hash)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "token not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, tok)
}

func (s *Server) deleteToken(w http.ResponseWriter, r *http.Request) {
	hash, err := hex.DecodeString(r.PathValue("tid"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	switch err := s.store.DeleteEnrollToken(r.Context(), hash); {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "token not found")
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// composeTemplates are the agent compose files offered with an onboarding
// link, for docker and podman.
var composeTemplates = map[string]*template.Template{
	"docker": template.Must(template.New("docker").Parse(`# hafleet agent for {{.Name}}. Start with: docker compose up -d
services:
  hafleet-agent:
    image: ghcr.io/stamp/hafleet-agent:{{.Version}}
    restart: unless-stopped
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    environment:
      HAFLEET_ENROLL: {{.Link}}
      DOCKER_HOST: tcp://socket-proxy:2375
    volumes:
      - /:/host:ro
      - agent-state:/var/lib/hafleet-agent
    depends_on: [socket-proxy]

  socket-proxy:
    image: tecnativa/docker-socket-proxy:3.4
    restart: unless-stopped
    environment: { CONTAINERS: 1, IMAGES: 1, INFO: 1, VERSION: 1, POST: 0 }
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro

volumes:
  agent-state:
`)),
	"podman": template.Must(template.New("podman").Parse(`# hafleet agent for {{.Name}}. Enable the socket once:
#   sudo systemctl enable --now podman.socket
# then: podman compose up -d
services:
  hafleet-agent:
    image: ghcr.io/stamp/hafleet-agent:{{.Version}}
    restart: unless-stopped
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    environment:
      HAFLEET_ENROLL: {{.Link}}
      DOCKER_HOST: unix:///run/podman/podman.sock
    volumes:
      - /:/host:ro
      - /run/podman/podman.sock:/run/podman/podman.sock:ro
      - agent-state:/var/lib/hafleet-agent

volumes:
  agent-state:
`)),
}

// imageTag is the agent image tag to put in compose files: the server's
// own minor version, or latest for development builds.
func imageTag(v string) string {
	v = strings.TrimPrefix(v, "v")
	parts := strings.Split(v, ".")
	if len(parts) < 2 || parts[0] == "" || strings.ContainsAny(v, "-+ ") {
		return "latest"
	}
	return parts[0] + "." + parts[1]
}

// composeFile fills a compose template; it is also used by the portal.
func (s *Server) composeFile(runtime, name, link string) (string, error) {
	t, ok := composeTemplates[runtime]
	if !ok {
		return "", fmt.Errorf("unknown runtime %q", runtime)
	}
	var b strings.Builder
	err := t.Execute(&b, map[string]string{"Name": composeSafe(name), "Version": imageTag(version.Version), "Link": link})
	return b.String(), err
}

// composeSafe keeps a host name from breaking out of the YAML comment.
func composeSafe(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if s == "" {
		return "a new host"
	}
	return s
}

// enrollCompose serves a ready compose file for an unused onboarding link,
// so a host can be set up with one curl. The token in the path is the
// credential; nothing is served for a used, expired or unknown token.
func (s *Server) enrollCompose(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	tok, err := s.store.GetEnrollToken(r.Context(), auth.HashToken(token))
	if err != nil || tok.UsedAt != nil || !s.now().Before(tok.ExpiresAt) {
		http.Error(w, "unknown, used or expired onboarding link", http.StatusNotFound)
		return
	}
	runtime := r.URL.Query().Get("runtime")
	if runtime == "" {
		runtime = "docker"
	}
	base := (&url.URL{Scheme: "https", Host: r.Host}).String()
	if s.cfg.AgentURL != "" {
		base = s.cfg.AgentURL
	} else if r.TLS == nil && s.cfg.InsecureCookies {
		base = "http://" + r.Host
	}
	body, err := s.composeFile(runtime, tok.Name, api.EnrollLink(base, token))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, body)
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
