package imageref

import "testing"

func TestParse(t *testing.T) {
	cases := map[string]string{
		"nginx":                        "docker.io/library/nginx:latest",
		"nginx:1.27":                   "docker.io/library/nginx:1.27",
		"eclipse-mosquitto@sha256:abc": "docker.io/library/eclipse-mosquitto@sha256:abc",
		"homeassistant/home-assistant": "docker.io/homeassistant/home-assistant:latest",
		"ghcr.io/home-assistant/home-assistant:stable": "ghcr.io/home-assistant/home-assistant:stable",
		"localhost:5000/app:1":                         "localhost:5000/app:1",
		"index.docker.io/library/nginx":                "docker.io/library/nginx:latest",
		"docker.io/nginx:1":                            "docker.io/library/nginx:1",
		"registry.local:5000/a/b:v@sha256:x":           "registry.local:5000/a/b:v@sha256:x",
	}
	for in, want := range cases {
		if got := Parse(in).String(); got != want {
			t.Errorf("Parse(%q) = %q, want %q", in, got, want)
		}
	}
	if r := Parse("ghcr.io/a/b:1"); r.Registry != "ghcr.io" || r.Repository != "a/b" || r.Tag != "1" || r.Name() != "ghcr.io/a/b" {
		t.Fatalf("parts = %+v", r)
	}
}
