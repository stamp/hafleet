// Package imageref parses container image references such as
// "nginx:1.27", "ghcr.io/home-assistant/home-assistant:stable" or
// "eclipse-mosquitto@sha256:...".
package imageref

import "strings"

// Ref is a parsed image reference.
type Ref struct {
	Registry   string // e.g. docker.io, ghcr.io, localhost:5000
	Repository string // e.g. library/nginx, home-assistant/home-assistant
	Tag        string // empty when only a digest was given
	Digest     string // sha256:...
}

// Split splits a reference into repository (with registry), tag and digest
// without normalising it.
func Split(ref string) (repo, tag, digest string) {
	if i := strings.IndexByte(ref, '@'); i >= 0 {
		ref, digest = ref[:i], ref[i+1:]
	}
	slash := strings.LastIndexByte(ref, '/')
	if i := strings.LastIndexByte(ref, ':'); i > slash {
		ref, tag = ref[:i], ref[i+1:]
	}
	return ref, tag, digest
}

// Parse parses and normalises ref. Short Docker Hub names get the
// docker.io registry and the library/ namespace; a missing tag becomes
// "latest" unless a digest is given.
func Parse(ref string) Ref {
	repo, tag, digest := Split(ref)
	r := Ref{Tag: tag, Digest: digest}
	first, rest, found := strings.Cut(repo, "/")
	switch {
	case !found:
		r.Registry, r.Repository = "docker.io", "library/"+repo
	case first == "localhost" || strings.ContainsAny(first, ".:"):
		r.Registry, r.Repository = first, rest
		if first == "index.docker.io" || first == "registry-1.docker.io" {
			r.Registry = "docker.io"
		}
		if r.Registry == "docker.io" && !strings.Contains(rest, "/") {
			r.Repository = "library/" + rest
		}
	default:
		r.Registry, r.Repository = "docker.io", repo
	}
	if r.Tag == "" && r.Digest == "" {
		r.Tag = "latest"
	}
	return r
}

// Name returns registry/repository, e.g. docker.io/library/nginx.
func (r Ref) Name() string { return r.Registry + "/" + r.Repository }

// String returns the normalised reference.
func (r Ref) String() string {
	s := r.Name()
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}
