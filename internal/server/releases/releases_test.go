package releases

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFetchForks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/citruz/haos-rockpi/releases/latest" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"tag_name": "18.0+20260625"}`))
	}))
	defer srv.Close()
	got, err := FetchForks(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if got["citruz/haos-rockpi"] != "18.0" {
		t.Errorf("got %v", got)
	}
}

func TestFetchBoards(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"supervisor": "2026.11.0", "homeassistant": {"default": "2026.11.3"}, "hassos": {"rpi4-64": "18.5", "ova": "18.5"}}`))
	}))
	defer srv.Close()
	r, err := Fetch(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if r.OS != "18.5" || r.OSBoards["rpi4-64"] != "18.5" || r.OSBoards["rockpi-4b"] != "" {
		t.Errorf("got %+v", r)
	}
}
