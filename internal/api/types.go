// Package api holds the request and response types shared by the server
// and the agents.
package api

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	PathEnroll      = "/api/v1/enroll"
	PathReport      = "/api/v1/report"
	PathSBOM        = "/api/v1/sbom"
	PathAgentConfig = "/api/v1/agent/config"
	PathRotate      = "/api/v1/agent/rotate"
)

// EnrollRequest is sent once by a new agent.
type EnrollRequest struct {
	Token        string `json:"token"`
	Hostname     string `json:"hostname"`
	Kind         string `json:"kind"`
	AgentVersion string `json:"agent_version"`
}

// EnrollResponse carries the agent's identity. The secret is shown once.
type EnrollResponse struct {
	HostID string `json:"host_id"`
	Secret string `json:"secret"` // base64url
}

// AgentConfig is fetched by agents on start and periodically.
type AgentConfig struct {
	IntervalSeconds int  `json:"interval_seconds"`
	SBOMEnabled     bool `json:"sbom_enabled"`
	// RotateSecret asks the agent to rotate its secret now.
	RotateSecret bool `json:"rotate_secret"`
}

// RotateResponse carries the agent's new secret. The old one stays valid
// until the agent signs a request with the new one.
type RotateResponse struct {
	Secret string `json:"secret"` // base64url
}

// CreateTagRequest creates or renames a tag (admin).
type CreateTagRequest struct {
	Name string `json:"name"`
}

// UpdateHostRequest changes a host's name and/or tags (admin). Fields left
// out stay as they are.
type UpdateHostRequest struct {
	Name *string   `json:"name,omitempty"`
	Tags *[]string `json:"tags,omitempty"`
}

// CreateTokenRequest creates an enrollment token (admin). The host that
// enrolls with it gets the name and tags.
type CreateTokenRequest struct {
	Name     string   `json:"name,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	TTLHours int      `json:"ttl_hours,omitempty"`
}

// CreateTokenResponse returns the plain token and onboarding link once.
type CreateTokenResponse struct {
	ID        string    `json:"id"`
	Token     string    `json:"token"`
	Link      string    `json:"link"`
	ExpiresAt time.Time `json:"expires_at"`
}

// PathEnrollLink prefixes onboarding links: <agent URL>/e/<token>.
const PathEnrollLink = "/e/"

// EnrollLink builds an onboarding link from the agent URL and a token.
func EnrollLink(agentURL, token string) string {
	return strings.TrimRight(agentURL, "/") + PathEnrollLink + token
}

// ParseEnrollLink splits an onboarding link into the server URL and the
// enrollment token.
func ParseEnrollLink(link string) (server, token string, err error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", "", fmt.Errorf("enrollment link %q is not an http(s) URL", link)
	}
	i := strings.LastIndex(u.Path, PathEnrollLink)
	if i < 0 || i+len(PathEnrollLink) >= len(u.Path) || strings.Contains(u.Path[i+len(PathEnrollLink):], "/") {
		return "", "", fmt.Errorf("enrollment link %q does not end in %s<token>", link, PathEnrollLink)
	}
	token = u.Path[i+len(PathEnrollLink):]
	u.Path, u.RawQuery, u.Fragment = u.Path[:i], "", ""
	return strings.TrimRight(u.String(), "/"), token, nil
}

// Error is the body of every non-2xx response.
type Error struct {
	Error string `json:"error"`
}
