package containers

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stamp/hafleet/internal/agent/hostfs"
	"github.com/stamp/hafleet/internal/report"
)

func fakeEngine(t *testing.T, podman bool) http.Handler {
	version := `{"Version":"27.3.1","Platform":{"Name":"Docker Engine - Community"},"Components":[{"Name":"Engine","Version":"27.3.1"}]}`
	if podman {
		version = `{"Version":"5.2.2","Platform":{"Name":"linux/amd64/ubuntu-24.04"},"Components":[{"Name":"Podman Engine","Version":"5.2.2"}]}`
	}
	routes := map[string]string{
		"/version": version,
		"/info":    `{"SecurityOptions":["name=apparmor","name=seccomp,profile=builtin"]}`,
		"/containers/json": `[
			{"Id":"aaa111","Names":["/homeassistant"],"Image":"ghcr.io/home-assistant/home-assistant:stable","ImageID":"sha256:img1","State":"running","Labels":{"com.docker.compose.project":"ha"}},
			{"Id":"bbb222","Names":["/mosquitto"],"Image":"eclipse-mosquitto:2","ImageID":"sha256:img2","State":"running","Labels":{}},
			{"Id":"ccc333","Names":["/oneshot"],"Image":"busybox","ImageID":"sha256:img3","State":"exited","Labels":{"PODMAN_SYSTEMD_UNIT":"oneshot.service"}}
		]`,
		"/containers/aaa111/json":  `{"HostConfig":{"RestartPolicy":{"Name":"unless-stopped"}},"Config":{"Image":"ghcr.io/home-assistant/home-assistant:stable"}}`,
		"/containers/bbb222/json":  `{"HostConfig":{"RestartPolicy":{"Name":"no"}},"Config":{"Image":"eclipse-mosquitto:2"}}`,
		"/containers/ccc333/json":  `{"HostConfig":{"RestartPolicy":{"Name":""}},"Config":{"Image":"busybox"}}`,
		"/images/sha256:img1/json": `{"RepoDigests":["ghcr.io/home-assistant/home-assistant@sha256:aaaa"],"Config":{"Labels":{"io.hass.version":"2026.11.2","org.opencontainers.image.version":"2026.11.2"}}}`,
		"/images/sha256:img2/json": `{"RepoDigests":["eclipse-mosquitto@sha256:bbbb","myregistry.local/eclipse-mosquitto@sha256:cccc"],"Config":{"Labels":{}}}`,
		"/images/sha256:img3/json": `{"RepoDigests":[],"Config":{"Labels":null}}`,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := routes[r.URL.Path]
		if !ok {
			http.Error(w, "not found: "+r.URL.Path, http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	})
}

func byName(r *report.Report, typ string) map[string]report.Component {
	out := map[string]report.Component{}
	for _, c := range r.Components {
		if c.Type == typ {
			out[c.Name] = c
		}
	}
	return out
}

func TestDocker(t *testing.T) {
	srv := httptest.NewServer(fakeEngine(t, false))
	defer srv.Close()

	var r report.Report
	c := Collector{Host: "tcp://" + strings.TrimPrefix(srv.URL, "http://"), FS: hostfs.New(t.TempDir())}
	if err := c.Collect(context.Background(), &r); err != nil {
		t.Fatal(err)
	}
	eng := byName(&r, report.ComponentContainerEngine)["docker"]
	if eng.Installed != "27.3.1" {
		t.Fatalf("engine = %+v", eng)
	}
	cs := byName(&r, report.ComponentContainer)
	ha := cs["homeassistant"]
	if ha.Installed != "2026.11.2" || ha.Digest != "sha256:aaaa" || ha.Extra["starts_on_boot"] != "true" || ha.Extra["compose_project"] != "ha" {
		t.Fatalf("homeassistant = %+v", ha)
	}
	mq := cs["mosquitto"]
	if mq.Installed != "2" || mq.Digest != "sha256:bbbb" || mq.Extra["starts_on_boot"] != "false" || mq.Extra["restart_policy"] != "no" {
		t.Fatalf("mosquitto = %+v", mq)
	}
	if cs["oneshot"].Installed != "latest" || cs["oneshot"].Extra["state"] != "exited" {
		t.Fatalf("oneshot = %+v", cs["oneshot"])
	}
	core := byName(&r, report.ComponentHACore)["core"]
	if core.Installed != "2026.11.2" || core.Extra["container"] != "homeassistant" {
		t.Fatalf("ha core = %+v", core)
	}
}

func TestPodmanOverUnixSocket(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "podman.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("unix sockets unavailable:", err)
	}
	srv := &http.Server{Handler: fakeEngine(t, true)}
	go srv.Serve(ln)
	defer srv.Close()

	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "etc/systemd/system/default.target.wants"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/systemd/system/default.target.wants/podman-restart.service"), nil, 0o644)
	os.MkdirAll(filepath.Join(root, "etc/containers/systemd"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/containers/systemd/oneshot.container"), nil, 0o644)
	os.MkdirAll(filepath.Join(root, "var/lib/systemd/linger"), 0o755)
	os.WriteFile(filepath.Join(root, "var/lib/systemd/linger/stamp"), nil, 0o644)

	var r report.Report
	if err := (Collector{Host: "unix://" + sock, FS: hostfs.New(root)}).Collect(context.Background(), &r); err != nil {
		t.Fatal(err)
	}
	eng := byName(&r, report.ComponentContainerEngine)["podman"]
	if eng.Extra["podman_restart_service"] != "true" || eng.Extra["linger_users"] != "stamp" || eng.Extra["quadlets"] != "oneshot.container" {
		t.Fatalf("engine = %+v", eng)
	}
	cs := byName(&r, report.ComponentContainer)
	// unless-stopped does not survive a reboot on Podman; systemd units do.
	if cs["homeassistant"].Extra["starts_on_boot"] != "false" || cs["oneshot"].Extra["starts_on_boot"] != "true" {
		t.Fatalf("containers = %+v", cs)
	}
}

func TestNoEngine(t *testing.T) {
	var r report.Report
	err := (Collector{Host: "unix://" + filepath.Join(t.TempDir(), "missing.sock")}).Collect(context.Background(), &r)
	if err != nil || len(r.Components) != 0 {
		t.Fatalf("missing engine: err=%v components=%v", err, r.Components)
	}
}

func TestRefs(t *testing.T) {
	cases := map[string]string{
		"nginx":                        "docker.io/library/nginx",
		"nginx:1.27":                   "docker.io/library/nginx",
		"eclipse-mosquitto@sha256:x":   "docker.io/library/eclipse-mosquitto",
		"homeassistant/home-assistant": "docker.io/homeassistant/home-assistant",
		"ghcr.io/home-assistant/home-assistant:stable": "ghcr.io/home-assistant/home-assistant",
		"localhost:5000/app:1":                         "localhost:5000/app",
		"index.docker.io/library/nginx":                "docker.io/library/nginx",
	}
	for in, want := range cases {
		if got := normalizeRepo(in); got != want {
			t.Errorf("normalizeRepo(%q) = %q, want %q", in, got, want)
		}
	}
	if !isHomeAssistant("homeassistant/home-assistant:2026.11") || isHomeAssistant("ghcr.io/home-assistant/esphome") {
		t.Fatal("isHomeAssistant")
	}
	if got := tagOf("localhost:5000/app"); got != "latest" {
		t.Fatalf("tagOf = %q", got)
	}
}
