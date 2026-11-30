// Package registry looks up which digest an image tag currently points to,
// using the OCI distribution API with anonymous bearer tokens (Docker Hub,
// GHCR, Quay and most other public registries).
package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/stamp/hafleet/internal/imageref"
	"github.com/stamp/hafleet/internal/netguard"
)

// Accept lists manifest types; multi-arch indexes are what tags normally
// point to and what "docker pull" records in RepoDigests.
var accept = strings.Join([]string{
	"application/vnd.oci.image.index.v1+json",
	"application/vnd.docker.distribution.manifest.list.v2+json",
	"application/vnd.oci.image.manifest.v1+json",
	"application/vnd.docker.distribution.manifest.v2+json",
}, ", ")

// Checker resolves tags to digests.
type Checker struct {
	// HTTP defaults to a client that only connects to public addresses,
	// since image references come from agent reports.
	HTTP *http.Client
	// Scheme is "https" unless set (tests use the server's own client).
	Scheme string
}

// ErrNoTag is returned for references that only carry a digest.
var ErrNoTag = errors.New("reference has no tag")

func (c Checker) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return netguard.Client(20 * time.Second)
}

func registryHost(r imageref.Ref) string {
	if r.Registry == "docker.io" {
		return "registry-1.docker.io"
	}
	return r.Registry
}

// Digest returns the digest the tag of ref points to.
func (c Checker) Digest(ctx context.Context, ref string) (string, error) {
	r := imageref.Parse(ref)
	if r.Tag == "" {
		return "", ErrNoTag
	}
	scheme := c.Scheme
	if scheme == "" {
		scheme = "https"
	}
	u := fmt.Sprintf("%s://%s/v2/%s/manifests/%s", scheme, registryHost(r), r.Repository, url.PathEscape(r.Tag))

	resp, err := c.request(ctx, http.MethodHead, u, "")
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		token, err := c.token(ctx, resp.Header.Get("WWW-Authenticate"))
		if err != nil {
			return "", err
		}
		if resp, err = c.request(ctx, http.MethodHead, u, token); err != nil {
			return "", err
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK && resp.Header.Get("Docker-Content-Digest") == "" {
			return c.digestFromBody(ctx, u, token)
		}
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return "", fmt.Errorf("%s: tag not found", ref)
	case resp.StatusCode != http.StatusOK:
		return "", fmt.Errorf("%s: registry returned %d", ref, resp.StatusCode)
	}
	if d := resp.Header.Get("Docker-Content-Digest"); d != "" {
		return d, nil
	}
	return c.digestFromBody(ctx, u, "")
}

func (c Checker) request(ctx context.Context, method, u, token string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "hafleet")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return c.client().Do(req)
}

// digestFromBody GETs the manifest and hashes it, for registries that do
// not send Docker-Content-Digest on HEAD.
func (c Checker) digestFromBody(ctx context.Context, u, token string) (string, error) {
	resp, err := c.request(ctx, http.MethodGet, u, token)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("manifest: registry returned %d", resp.StatusCode)
	}
	if d := resp.Header.Get("Docker-Content-Digest"); d != "" {
		return d, nil
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(resp.Body, 4<<20)); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// parseChallenge parses `Bearer realm="...",service="...",scope="..."`.
func parseChallenge(h string) (scheme string, params map[string]string) {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(h), " ")
	params = map[string]string{}
	for rest != "" {
		var kv string
		// Split on commas outside quotes.
		inQ := false
		i := 0
		for ; i < len(rest); i++ {
			if rest[i] == '"' {
				inQ = !inQ
			}
			if rest[i] == ',' && !inQ {
				break
			}
		}
		kv, rest = rest[:i], strings.TrimPrefix(rest[i:], ",")
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if ok {
			params[strings.ToLower(k)] = strings.Trim(v, `"`)
		}
	}
	return scheme, params
}

func (c Checker) token(ctx context.Context, challenge string) (string, error) {
	scheme, p := parseChallenge(challenge)
	if !strings.EqualFold(scheme, "Bearer") || p["realm"] == "" {
		return "", fmt.Errorf("registry requires unsupported auth %q", challenge)
	}
	q := url.Values{}
	if p["service"] != "" {
		q.Set("service", p["service"])
	}
	if p["scope"] != "" {
		q.Set("scope", p["scope"])
	}
	realm := p["realm"]
	if ru, err := url.Parse(realm); err != nil || ru.Scheme != "https" || ru.Host == "" {
		return "", fmt.Errorf("registry token realm %q is not an https URL", realm)
	}
	sep := "?"
	if strings.Contains(realm, "?") {
		sep = "&"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm+sep+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "hafleet")
	resp, err := c.client().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token endpoint returned %d", resp.StatusCode)
	}
	var t struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&t); err != nil {
		return "", err
	}
	if t.Token != "" {
		return t.Token, nil
	}
	if t.AccessToken != "" {
		return t.AccessToken, nil
	}
	return "", errors.New("token endpoint returned no token")
}
