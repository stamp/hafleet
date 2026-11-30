package api

import "testing"

func TestEnrollLink(t *testing.T) {
	for _, base := range []string{"https://agents.example.se", "https://agents.example.se/", "https://example.se/hafleet"} {
		link := EnrollLink(base, "abc_DEF-123")
		server, token, err := ParseEnrollLink(link)
		want := base
		if want[len(want)-1] == '/' {
			want = want[:len(want)-1]
		}
		if err != nil || server != want || token != "abc_DEF-123" {
			t.Errorf("%s: %q %q %v", link, server, token, err)
		}
	}
	for _, bad := range []string{"", "agents.example.se/e/x", "ftp://a/e/x", "https://a/x", "https://a/e/", "https://a/e/x/y"} {
		if _, _, err := ParseEnrollLink(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
