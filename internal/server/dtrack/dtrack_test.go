package dtrack

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClient(t *testing.T) {
	var uploaded map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "k" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/bom":
			json.NewDecoder(r.Body).Decode(&uploaded)
			w.Write([]byte(`{"token":"t"}`))
		case r.URL.Path == "/api/v1/project/lookup":
			if r.URL.Query().Get("name") == "hafleet/host/h_1" && r.URL.Query().Get("version") == "current" {
				w.Write([]byte(`{"uuid":"u-1"}`))
				return
			}
			http.NotFound(w, r)
		case r.URL.Path == "/api/v1/finding/project/u-1":
			w.Write([]byte(`[
				{"component":{"name":"openssl","version":"3.0.13"},"vulnerability":{"vulnId":"CVE-2026-1","source":"NVD","severity":"CRITICAL","cvssV3BaseScore":9.8},"analysis":{"isSuppressed":false}},
				{"component":{"name":"zlib","version":"1.3"},"vulnerability":{"vulnId":"CVE-2026-2","source":"NVD","severity":"HIGH","cvssV2BaseScore":7.1},"analysis":{"isSuppressed":false,"state":"NOT_AFFECTED"}},
				{"component":{"name":"x","version":"1"},"vulnerability":{"vulnId":"GHSA-x","source":"GITHUB","severity":"LOW"},"analysis":{"isSuppressed":true}}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := Client{URL: srv.URL + "/", APIKey: "k"}
	ctx := context.Background()

	if err := c.UploadBOM(ctx, "hafleet/host/h_1", "current", []byte(`{"bomFormat":"CycloneDX"}`)); err != nil {
		t.Fatal(err)
	}
	bom, _ := base64.StdEncoding.DecodeString(uploaded["bom"].(string))
	if uploaded["projectName"] != "hafleet/host/h_1" || uploaded["autoCreate"] != true || string(bom) != `{"bomFormat":"CycloneDX"}` {
		t.Fatalf("upload = %v", uploaded)
	}
	uuid, err := c.ProjectUUID(ctx, "hafleet/host/h_1", "current")
	if err != nil || uuid != "u-1" {
		t.Fatalf("uuid = %q %v", uuid, err)
	}
	if _, err := c.ProjectUUID(ctx, "nope", "1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing project: %v", err)
	}
	f, err := c.Findings(ctx, "u-1")
	if err != nil || len(f) != 1 || f[0].Vulnerability.VulnID != "CVE-2026-1" || f[0].Score() != 9.8 {
		t.Fatalf("findings = %+v %v", f, err)
	}
	if err := (Client{URL: srv.URL, APIKey: "bad"}).UploadBOM(ctx, "a", "b", nil); err == nil {
		t.Fatal("bad key accepted")
	}
}
