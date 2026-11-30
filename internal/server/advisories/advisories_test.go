package advisories

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFetchPaginates(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gh" {
			t.Errorf("auth = %q", r.Header.Get("Authorization"))
		}
		if r.URL.Query().Get("page") == "" {
			w.Header().Set("Link", `<`+srv.URL+r.URL.Path+`?page=2>; rel="next", <x>; rel="last"`)
			w.Write([]byte(`[{"ghsa_id":"GHSA-aaaa","cve_id":"CVE-2026-1","summary":"XSS in frontend","severity":"high","state":"published",
				"html_url":"https://github.com/home-assistant/core/security/advisories/GHSA-aaaa",
				"vulnerabilities":[{"package":{"ecosystem":"pip","name":"homeassistant"},"vulnerable_version_range":">= 2026.1.0, < 2026.3.2","patched_versions":"2026.3.2"}]}]`))
			return
		}
		w.Write([]byte(`[{"ghsa_id":"GHSA-bbbb","summary":"Withdrawn","severity":"low","state":"published","withdrawn_at":"2026-01-01T00:00:00Z","vulnerabilities":[]},
			{"ghsa_id":"GHSA-cccc","summary":"Old","severity":"medium","state":"published","vulnerabilities":[{"vulnerable_version_range":"< 2025.1.0","patched_versions":"2025.1.0"}]}]`))
	}))
	defer srv.Close()

	got, err := Client{BaseURL: srv.URL, Token: "gh"}.Fetch(context.Background(), "home-assistant/core")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "GHSA-aaaa" || got[0].CVE != "CVE-2026-1" || got[1].ID != "GHSA-cccc" {
		t.Fatalf("advisories = %+v", got)
	}
	if !got[0].Affects("2026.3.1") || got[0].Affects("2026.3.2") || got[0].Affects("2025.12.0") {
		t.Fatal("range evaluation")
	}
}
