package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stamp/hafleet/internal/api"
	"github.com/stamp/hafleet/internal/auth"
	"github.com/stamp/hafleet/internal/server/store/memstore"
)

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func TestLogoutEverywhere(t *testing.T) {
	srv, _, _ := portalEnv(t)
	a, b := client(t), client(t)
	for _, c := range []*http.Client{a, b} {
		resp, err := c.PostForm(srv.URL+"/login", url.Values{"token": {adminToken}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if code, page := get(t, b, srv.URL+"/"); code != 200 || strings.Contains(page, "Admin token") {
		t.Fatal("b not logged in")
	}
	resp, err := a.PostForm(srv.URL+"/logout-all", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if _, page := get(t, b, srv.URL+"/"); !strings.Contains(page, "Admin token") {
		t.Fatal("other session still valid after log out everywhere")
	}
	// Logging in again works.
	resp, _ = b.PostForm(srv.URL+"/login", url.Values{"token": {adminToken}})
	resp.Body.Close()
	if _, page := get(t, b, srv.URL+"/"); strings.Contains(page, "Admin token") {
		t.Fatal("cannot log in after log out everywhere")
	}
}

func TestLoginRateLimit(t *testing.T) {
	srv, _, _ := portalEnv(t)
	for range maxFailedLogins {
		resp, err := noRedirect.PostForm(srv.URL+"/login", url.Values{"token": {"wrong"}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	// Now even the right token is refused for this client.
	resp, err := noRedirect.PostForm(srv.URL+"/login", url.Values{"token": {adminToken}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("Location") != "/login?e=limit" || len(resp.Cookies()) != 0 {
		t.Fatalf("blocked login: %v %v", resp.Header.Get("Location"), resp.Cookies())
	}
	// The admin API shares the limit.
	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/hosts", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("admin API while blocked: %d", resp.StatusCode)
	}
}

func TestLoginExplainsDroppedSecureCookie(t *testing.T) {
	// After a successful login the browser lands on /?login. Arriving there
	// without the cookie means the browser dropped it (Secure on plain HTTP).
	// Cookie jars differ on loopback, so this checks the redirect directly.
	s := New(memstore.New(), Config{AdminToken: adminToken}, nil, nil)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	resp, err := noRedirect.PostForm(srv.URL+"/login", url.Values{"token": {adminToken}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("Location") != "/?login" {
		t.Fatalf("login redirects to %q", resp.Header.Get("Location"))
	}
	resp, err = noRedirect.Get(srv.URL + "/?login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("Location") != "/login?e=cookie" {
		t.Fatalf("without cookie: %q", resp.Header.Get("Location"))
	}
	_, page := get(t, client(t), srv.URL+"/login?e=cookie")
	if !strings.Contains(page, "HAFLEET_INSECURE_COOKIES") {
		t.Fatal("login page does not explain the dropped cookie")
	}
}

func TestClientIP(t *testing.T) {
	proxies, err := ParseTrustedProxies("private, 203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	s := New(memstore.New(), Config{TrustedProxies: proxies}, nil, nil)
	for _, tc := range []struct{ remote, xff, want string }{
		{"198.51.100.7:1234", "1.2.3.4", "198.51.100.7"},       // untrusted peer: header ignored
		{"172.18.0.3:1234", "1.2.3.4", "1.2.3.4"},              // Caddy in compose
		{"172.18.0.3:1234", "6.6.6.6, 1.2.3.4", "1.2.3.4"},     // spoofed left part ignored
		{"172.18.0.3:1234", "1.2.3.4, 203.0.113.9", "1.2.3.4"}, // chain of trusted proxies
		{"172.18.0.3:1234", "", "172.18.0.3"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.remote
		if tc.xff != "" {
			r.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := s.clientIP(r); got != tc.want {
			t.Errorf("remote %s xff %q: %s, want %s", tc.remote, tc.xff, got, tc.want)
		}
	}
}

type failReader struct{ t *testing.T }

func (f failReader) Read([]byte) (int, error) {
	f.t.Error("body read before the host was authenticated")
	return 0, errors.New("must not read")
}

func TestAgentBodyNotReadBeforeHostCheck(t *testing.T) {
	s := New(memstore.New(), Config{AdminToken: adminToken}, nil, nil)
	h := s.AgentHandler()
	for name, set := range map[string]func(*http.Request){
		"no headers":   func(*http.Request) {},
		"unknown host": func(r *http.Request) { auth.Sign(r, "h_nope", []byte("x"), nil, s.now()) },
	} {
		r := httptest.NewRequest("POST", api.PathSBOM, failReader{t})
		set(r)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
}
