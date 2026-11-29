// Package store defines the server's persistence interface.
package store

import (
	"context"
	"errors"
	"time"
)

var (
	ErrNotFound     = errors.New("not found")
	ErrTokenInvalid = errors.New("enrollment token invalid, used or expired")
)

// Site is a customer or location (a family, a company).
type Site struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

// Host is a machine running an agent.
type Host struct {
	ID           string    `json:"id"`
	SiteID       int64     `json:"site_id"`
	Hostname     string    `json:"hostname"`
	Kind         string    `json:"kind"`
	AgentVersion string    `json:"agent_version"`
	Secret       []byte    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	LastSeen     time.Time `json:"last_seen"`
	Revoked      bool      `json:"revoked"`
}

// HostSummary is a host joined with its site, for listings.
type HostSummary struct {
	Host
	SiteName string `json:"site_name"`
}

// Store is implemented by the SQLite store and the in-memory test store.
type Store interface {
	CreateSite(ctx context.Context, name string, now time.Time) (Site, error)
	ListSites(ctx context.Context) ([]Site, error)

	// CreateEnrollToken stores the hash of a one-time enrollment token.
	CreateEnrollToken(ctx context.Context, siteID int64, tokenHash []byte, expires, now time.Time) error
	// Enroll consumes a token and creates the host in one transaction.
	// It returns ErrTokenInvalid if the token is unknown, used or expired.
	Enroll(ctx context.Context, tokenHash []byte, h Host, now time.Time) (Host, error)

	GetHost(ctx context.Context, id string) (Host, error)
	ListHosts(ctx context.Context) ([]HostSummary, error)
	RevokeHost(ctx context.Context, id string) error

	// SaveReport stores a report and updates the host's last seen time,
	// hostname and agent version.
	SaveReport(ctx context.Context, hostID, hostname, agentVersion string, received time.Time, raw []byte) error
	LatestReport(ctx context.Context, hostID string) (raw []byte, received time.Time, err error)
	// PruneReports deletes reports older than cutoff, always keeping the
	// latest report per host.
	PruneReports(ctx context.Context, cutoff time.Time) (int64, error)

	// Backup writes a consistent copy of the database to path.
	Backup(ctx context.Context, path string) error
	Close() error
}
