package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/stamp/hafleet/internal/auth"
	"github.com/stamp/hafleet/internal/server/store"
)

func login(t *testing.T, base string) *http.Client {
	t.Helper()
	c := client(t)
	resp, err := c.PostForm(base+"/login", url.Values{"token": {adminToken}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return c
}

func postForm(t *testing.T, c *http.Client, u string, v url.Values) (int, string) {
	t.Helper()
	resp, err := c.PostForm(u, v)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b bytes.Buffer
	_, _ = b.ReadFrom(resp.Body)
	return resp.StatusCode, b.String()
}

func TestSitesPortal(t *testing.T) {
	srv, st, now := portalEnv(t)
	c := login(t, srv.URL)

	if code, page := postForm(t, c, srv.URL+"/sites", url.Values{"name": {"Familjen"}}); code != 200 || !strings.Contains(page, "Familjen") {
		t.Fatalf("create site: %d", code)
	}
	if code, page := postForm(t, c, srv.URL+"/sites", url.Values{"name": {"Familjen"}}); code != 400 || !strings.Contains(page, "already exists") {
		t.Fatalf("duplicate site: %d", code)
	}
	sites, _ := st.ListSites(context.Background())
	id := sites[0].ID
	base := srv.URL + "/sites/" + itoa(id)

	// A new token is shown once, with install snippets, and works.
	_, page := postForm(t, c, base+"/tokens", url.Values{"ttl_hours": {"168"}})
	m := regexp.MustCompile(`<pre class="token">([A-Za-z0-9_-]{40,})</pre>`).FindStringSubmatch(page)
	if m == nil || !strings.Contains(page, "ENROLL_TOKEN="+m[1]) || !strings.Contains(page, "enroll_token: "+m[1]) {
		t.Fatalf("token page:\n%s", page)
	}
	toks, _ := st.ListEnrollTokens(context.Background(), id, now)
	if len(toks) != 1 || toks[0].ExpiresAt.Sub(now).Hours() != 168 {
		t.Fatalf("tokens = %+v", toks)
	}
	if !bytes.Equal(mustHex(t, toks[0].ID), auth.HashToken(m[1])) {
		t.Fatal("listed token does not match the shown one")
	}
	if _, page := get(t, c, srv.URL+"/sites"); strings.Contains(page, m[1]) || !strings.Contains(page, "Unused enrollment tokens") {
		t.Fatal("token shown again, or not listed")
	}

	// Delete it.
	postForm(t, c, base+"/tokens/"+toks[0].ID+"/delete", nil)
	if toks, _ := st.ListEnrollTokens(context.Background(), id, now); len(toks) != 0 {
		t.Fatal("token not deleted")
	}

	// Rename.
	postForm(t, c, base+"/rename", url.Values{"name": {"Mormor"}})
	if sites, _ := st.ListSites(context.Background()); sites[0].Name != "Mormor" {
		t.Fatalf("sites = %+v", sites)
	}

	// Not logged in: redirected.
	if code, page := postForm(t, client(t), base+"/tokens", nil); code != 200 || !strings.Contains(page, "Admin token") {
		t.Fatal("token created without a session")
	}
}

func TestOverviewShowsSiteFirst(t *testing.T) {
	srv, st, now := portalEnv(t)
	seed(t, st, now)
	_, page := get(t, login(t, srv.URL), srv.URL+"/")
	if !strings.Contains(page, "<strong>familjen</strong>") {
		t.Fatalf("overview:\n%s", page)
	}
}

func TestAdminAPIWithSessionCookie(t *testing.T) {
	srv, _, _ := portalEnv(t)
	c := login(t, srv.URL)

	code, body := get(t, c, srv.URL+"/api/v1/sites")
	if code != 200 || !strings.HasPrefix(strings.TrimSpace(body), "[") {
		t.Fatalf("GET with cookie: %d %s", code, body)
	}

	post := func(origin string) int {
		req, _ := http.NewRequest("POST", srv.URL+"/api/v1/sites", strings.NewReader(`{"name":"x`+origin+`"}`))
		req.Header.Set("Content-Type", "application/json")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := post(""); code != http.StatusForbidden {
		t.Fatalf("POST with cookie, no origin: %d", code)
	}
	if code := post("https://evil.example"); code != http.StatusForbidden {
		t.Fatalf("POST with cookie, other origin: %d", code)
	}
	if code := post(srv.URL); code != http.StatusCreated {
		t.Fatalf("POST with cookie, same origin: %d", code)
	}

	// No credentials: 401, and it does not count towards the login limit.
	for range maxFailedLogins + 2 {
		if code, _ := get(t, client(t), srv.URL+"/api/v1/sites"); code != http.StatusUnauthorized {
			t.Fatalf("anonymous: %d", code)
		}
	}
	if code, _ := get(t, c, srv.URL+"/api/v1/sites"); code != 200 {
		t.Fatalf("blocked after anonymous calls: %d", code)
	}
}

func TestSiteAndTokenAPI(t *testing.T) {
	e := newEnv(t)
	resp, body := e.admin("POST", "/api/v1/sites", map[string]string{"name": "a"})
	mustStatus(t, resp, body, http.StatusCreated)
	var site store.Site
	_ = json.Unmarshal(body, &site)
	p := "/api/v1/sites/" + itoa(site.ID)

	resp, body = e.admin("PATCH", p, map[string]string{"name": "b"})
	mustStatus(t, resp, body, http.StatusNoContent)
	resp, body = e.admin("POST", "/api/v1/sites", map[string]string{"name": "b"})
	mustStatus(t, resp, body, http.StatusConflict)

	resp, body = e.admin("POST", p+"/enroll-tokens", nil)
	mustStatus(t, resp, body, http.StatusCreated)
	resp, body = e.admin("GET", p+"/enroll-tokens", nil)
	mustStatus(t, resp, body, http.StatusOK)
	var toks []store.EnrollToken
	_ = json.Unmarshal(body, &toks)
	if len(toks) != 1 {
		t.Fatalf("tokens: %s", body)
	}
	resp, body = e.admin("DELETE", p+"/enroll-tokens/"+toks[0].ID, nil)
	mustStatus(t, resp, body, http.StatusNoContent)
	resp, body = e.admin("DELETE", p+"/enroll-tokens/"+toks[0].ID, nil)
	mustStatus(t, resp, body, http.StatusNotFound)
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
