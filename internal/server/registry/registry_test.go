package registry

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stamp/hafleet/internal/server/releases"
)

func TestDigestWithBearerToken(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if r.URL.Query().Get("scope") != "repository:home-assistant/home-assistant:pull" || r.URL.Query().Get("service") != "reg" {
				t.Errorf("token query = %v", r.URL.Query())
			}
			w.Write([]byte(`{"token":"abc"}`))
		case "/v2/home-assistant/home-assistant/manifests/stable":
			if r.Header.Get("Authorization") != "Bearer abc" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="`+srv.URL+`/token",service="reg",scope="repository:home-assistant/home-assistant:pull"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if !strings.Contains(r.Header.Get("Accept"), "image.index") {
				t.Errorf("accept = %q", r.Header.Get("Accept"))
			}
			w.Header().Set("Docker-Content-Digest", "sha256:remote")
		case "/v2/plain/app/manifests/1":
			// No digest header on HEAD: the checker must hash the body.
			if r.Method == http.MethodGet {
				w.Write([]byte(`{"schemaVersion":2}`))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")
	c := Checker{HTTP: srv.Client()}

	d, err := c.Digest(context.Background(), host+"/home-assistant/home-assistant:stable")
	if err != nil || d != "sha256:remote" {
		t.Fatalf("digest = %q, %v", d, err)
	}
	d, err = c.Digest(context.Background(), host+"/plain/app:1")
	if err != nil || !strings.HasPrefix(d, "sha256:") || len(d) != 71 {
		t.Fatalf("hashed digest = %q, %v", d, err)
	}
	if _, err := c.Digest(context.Background(), host+"/missing/app:1"); err == nil {
		t.Fatal("missing tag accepted")
	}
	if _, err := c.Digest(context.Background(), "nginx@sha256:x"); !errors.Is(err, ErrNoTag) {
		t.Fatalf("digest-only ref: %v", err)
	}
}

func TestParseChallenge(t *testing.T) {
	s, p := parseChallenge(`Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/nginx:pull,push"`)
	if s != "Bearer" || p["realm"] != "https://auth.docker.io/token" || p["service"] != "registry.docker.io" || p["scope"] != "repository:library/nginx:pull,push" {
		t.Fatalf("challenge = %q %v", s, p)
	}
}

func TestReleases(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"channel":"stable","supervisor":"2026.11.2","homeassistant":{"default":"2026.11.3","qemux86":"2026.11.3"},"hassos":{"ova":"16.3","rpi4-64":"16.3","odroid-n2":"16.2"}}`))
	}))
	defer srv.Close()
	r, err := releases.Fetch(context.Background(), srv.Client(), srv.URL)
	if err != nil || r.Core != "2026.11.3" || r.Supervisor != "2026.11.2" || r.OS != "16.3" {
		t.Fatalf("releases = %+v %v", r, err)
	}
}

func TestTokenRealmMustBeHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="http://169.254.169.254/latest",service="x"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	c := Checker{HTTP: srv.Client()}
	_, err := c.Digest(context.Background(), strings.TrimPrefix(srv.URL, "https://")+"/a/b:1")
	if err == nil || !strings.Contains(err.Error(), "realm") {
		t.Fatalf("err = %v, want realm rejection", err)
	}
}

func TestDefaultClientRefusesInternalRegistry(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("internal registry was contacted")
	}))
	defer srv.Close()
	_, err := Checker{}.Digest(context.Background(), strings.TrimPrefix(srv.URL, "https://")+"/a/b:1")
	if err == nil {
		t.Fatal("lookup against loopback registry succeeded")
	}
}
