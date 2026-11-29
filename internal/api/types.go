// Package api holds the request and response types shared by the server
// and the agents.
package api

import "time"

const (
	PathEnroll      = "/api/v1/enroll"
	PathReport      = "/api/v1/report"
	PathSBOM        = "/api/v1/sbom"
	PathAgentConfig = "/api/v1/agent/config"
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
}

// CreateSiteRequest creates a site (admin).
type CreateSiteRequest struct {
	Name string `json:"name"`
}

// CreateTokenRequest creates an enrollment token for a site (admin).
type CreateTokenRequest struct {
	TTLHours int `json:"ttl_hours,omitempty"`
}

// CreateTokenResponse returns the plain token once.
type CreateTokenResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Error is the body of every non-2xx response.
type Error struct {
	Error string `json:"error"`
}
