// Package containers collects running containers from the Docker or
// Podman API (normally through a read-only socket proxy): image, digest,
// version, restart policy and whether each container comes back after a
// reboot.
package containers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/stamp/hafleet/internal/agent/hostfs"
	"github.com/stamp/hafleet/internal/report"
)

// DefaultHost is used when DOCKER_HOST is not set.
const DefaultHost = "unix:///var/run/docker.sock"

// Collector implements collect.Collector.
type Collector struct {
	Host string    // DOCKER_HOST style: unix:///path or tcp://host:port
	FS   hostfs.FS // host file system, for Podman systemd checks
	HTTP *http.Client
}

func (Collector) Name() string { return "containers" }

func (c Collector) client() (*http.Client, string, error) {
	host := c.Host
	if host == "" {
		host = DefaultHost
	}
	u, err := url.Parse(host)
	if err != nil {
		return nil, "", fmt.Errorf("parse docker host %q: %w", host, err)
	}
	if c.HTTP != nil && u.Scheme != "unix" {
		return c.HTTP, "http://" + u.Host, nil
	}
	switch u.Scheme {
	case "tcp", "http":
		return &http.Client{Timeout: 20 * time.Second}, "http://" + u.Host, nil
	case "unix":
		sock := u.Path
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}}
		return &http.Client{Timeout: 20 * time.Second, Transport: tr}, "http://docker", nil
	}
	return nil, "", fmt.Errorf("unsupported docker host scheme %q", u.Scheme)
}

type api struct {
	hc   *http.Client
	base string
}

func (a api) get(ctx context.Context, p string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.base+p, nil)
	if err != nil {
		return err
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", p, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("GET %s: status %d: %s", p, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(v)
}

type versionResp struct {
	Version    string `json:"Version"`
	Components []struct {
		Name    string `json:"Name"`
		Version string `json:"Version"`
	} `json:"Components"`
	Platform struct {
		Name string `json:"Name"`
	} `json:"Platform"`
}

type infoResp struct {
	SecurityOptions []string `json:"SecurityOptions"`
}

type containerSummary struct {
	ID      string            `json:"Id"`
	Names   []string          `json:"Names"`
	Image   string            `json:"Image"`
	ImageID string            `json:"ImageID"`
	State   string            `json:"State"`
	Labels  map[string]string `json:"Labels"`
}

type containerInspect struct {
	HostConfig struct {
		RestartPolicy struct {
			Name string `json:"Name"`
		} `json:"RestartPolicy"`
	} `json:"HostConfig"`
	Config struct {
		Image  string            `json:"Image"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
}

type imageInspect struct {
	RepoTags    []string `json:"RepoTags"`
	RepoDigests []string `json:"RepoDigests"`
	Config      struct {
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
}

func (c Collector) Collect(ctx context.Context, r *report.Report) error {
	hc, base, err := c.client()
	if err != nil {
		return err
	}
	a := api{hc: hc, base: base}

	var ver versionResp
	if err := a.get(ctx, "/version", &ver); err != nil {
		if isNoEngine(err) {
			return nil // no container engine on this host
		}
		return err
	}
	engine := "docker"
	for _, comp := range ver.Components {
		if strings.Contains(strings.ToLower(comp.Name), "podman") {
			engine = "podman"
		}
	}
	if strings.Contains(strings.ToLower(ver.Platform.Name), "podman") {
		engine = "podman"
	}
	engineComp := report.Component{Type: report.ComponentContainerEngine, Name: engine, Installed: ver.Version, Extra: map[string]string{}}

	var errs []error
	var info infoResp
	if err := a.get(ctx, "/info", &info); err != nil {
		errs = append(errs, err)
	} else {
		for _, opt := range info.SecurityOptions {
			if strings.Contains(opt, "rootless") {
				engineComp.Extra["rootless"] = "true"
			}
		}
	}
	podmanRestart := false
	if engine == "podman" {
		podmanRestart = c.podmanRestartEnabled()
		engineComp.Extra["podman_restart_service"] = fmt.Sprint(podmanRestart)
		if users := c.lingerUsers(); len(users) > 0 {
			engineComp.Extra["linger_users"] = strings.Join(users, ",")
		}
		if q := c.quadlets(); len(q) > 0 {
			engineComp.Extra["quadlets"] = strings.Join(q, ",")
		}
	}
	r.Components = append(r.Components, engineComp)

	var list []containerSummary
	if err := a.get(ctx, "/containers/json?all=1", &list); err != nil {
		return errors.Join(append(errs, err)...)
	}
	sort.Slice(list, func(i, j int) bool { return name(list[i]) < name(list[j]) })

	images := map[string]*imageInspect{}
	for _, ct := range list {
		var ins containerInspect
		if err := a.get(ctx, "/containers/"+url.PathEscape(ct.ID)+"/json", &ins); err != nil {
			errs = append(errs, err)
			continue
		}
		img, ok := images[ct.ImageID]
		if !ok {
			img = &imageInspect{}
			if err := a.get(ctx, "/images/"+url.PathEscape(ct.ImageID)+"/json", img); err != nil {
				errs = append(errs, err)
			}
			images[ct.ImageID] = img
		}

		ref := ins.Config.Image
		if ref == "" {
			ref = ct.Image
		}
		policy := ins.HostConfig.RestartPolicy.Name
		labels := ct.Labels
		if len(labels) == 0 {
			labels = ins.Config.Labels
		}
		boot := startsOnBoot(engine, policy, labels, podmanRestart)

		comp := report.Component{
			Type:      report.ComponentContainer,
			Name:      name(ct),
			Image:     ref,
			Digest:    repoDigest(ref, img.RepoDigests),
			Installed: imageVersion(ref, img.Config.Labels),
			Extra: map[string]string{
				"state":          ct.State,
				"restart_policy": policy,
				"starts_on_boot": fmt.Sprint(boot),
				"image_id":       shortID(ct.ImageID),
			},
		}
		if p := labels["com.docker.compose.project"]; p != "" {
			comp.Extra["compose_project"] = p
		}
		if u := labels["PODMAN_SYSTEMD_UNIT"]; u != "" {
			comp.Extra["systemd_unit"] = u
		}
		r.Components = append(r.Components, comp)

		if isHomeAssistant(ref) {
			r.Components = append(r.Components, report.Component{
				Type: report.ComponentHACore, Name: "core", Installed: comp.Installed,
				Image: ref, Digest: comp.Digest, Extra: map[string]string{"container": comp.Name},
			})
		}
	}
	return errors.Join(errs...)
}

func isNoEngine(err error) bool {
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "dial" &&
		(strings.Contains(err.Error(), "no such file") || strings.Contains(err.Error(), "connection refused"))
}

func name(c containerSummary) string {
	if len(c.Names) > 0 {
		return strings.TrimPrefix(c.Names[0], "/")
	}
	return shortID(c.ID)
}

func shortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// startsOnBoot reports whether a container will be running again after the
// host reboots.
func startsOnBoot(engine, policy string, labels map[string]string, podmanRestart bool) bool {
	if engine == "podman" {
		if labels["PODMAN_SYSTEMD_UNIT"] != "" {
			return true // managed by systemd (Quadlet or generated unit)
		}
		return podmanRestart && policy == "always"
	}
	return policy == "always" || policy == "unless-stopped"
}

func (c Collector) podmanRestartEnabled() bool {
	for _, dir := range []string{"default.target.wants", "multi-user.target.wants"} {
		if c.FS.Exists(path.Join("/etc/systemd/system", dir, "podman-restart.service")) {
			return true
		}
	}
	return false
}

func (c Collector) lingerUsers() []string {
	entries, err := c.FS.ReadDir("/var/lib/systemd/linger")
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func (c Collector) quadlets() []string {
	var out []string
	for _, dir := range []string{"/etc/containers/systemd", "/usr/share/containers/systemd"} {
		entries, err := c.FS.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".container") || strings.HasSuffix(e.Name(), ".kube") || strings.HasSuffix(e.Name(), ".pod") {
				out = append(out, e.Name())
			}
		}
	}
	sort.Strings(out)
	return out
}

// isHomeAssistant reports whether an image is Home Assistant Core.
func isHomeAssistant(ref string) bool {
	repo := normalizeRepo(ref)
	return strings.HasSuffix(repo, "/home-assistant/home-assistant") || strings.HasSuffix(repo, "/homeassistant/home-assistant")
}

// imageVersion returns the version from OCI or HA labels, else the tag.
func imageVersion(ref string, labels map[string]string) string {
	for _, k := range []string{"org.opencontainers.image.version", "io.hass.version"} {
		if v := labels[k]; v != "" {
			return v
		}
	}
	return tagOf(ref)
}

// splitRef splits an image reference into repository, tag and digest.
func splitRef(ref string) (repo, tag, digest string) {
	if i := strings.IndexByte(ref, '@'); i >= 0 {
		ref, digest = ref[:i], ref[i+1:]
	}
	slash := strings.LastIndexByte(ref, '/')
	if i := strings.LastIndexByte(ref, ':'); i > slash {
		ref, tag = ref[:i], ref[i+1:]
	}
	return ref, tag, digest
}

func tagOf(ref string) string {
	_, tag, digest := splitRef(ref)
	if tag == "" && digest == "" {
		return "latest"
	}
	return tag
}

// normalizeRepo expands short Docker Hub names: nginx -> docker.io/library/nginx.
func normalizeRepo(ref string) string {
	repo, _, _ := splitRef(ref)
	first, rest, found := strings.Cut(repo, "/")
	switch {
	case !found:
		return "docker.io/library/" + repo
	case first == "localhost" || strings.ContainsAny(first, ".:"):
		if first == "index.docker.io" {
			return "docker.io/" + rest
		}
		return repo
	default:
		return "docker.io/" + repo
	}
}

// repoDigest picks the digest of ref's repository from the image's
// RepoDigests ("repo@sha256:...").
func repoDigest(ref string, digests []string) string {
	if _, _, d := splitRef(ref); d != "" {
		return d
	}
	want := normalizeRepo(ref)
	for _, rd := range digests {
		repo, _, d := splitRef(rd)
		if d != "" && normalizeRepo(repo) == want {
			return d
		}
	}
	if len(digests) == 1 {
		_, _, d := splitRef(digests[0])
		return d
	}
	return ""
}
