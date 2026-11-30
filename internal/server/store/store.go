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

// EnrollToken describes an unused, unexpired enrollment token. The token
// itself is never stored; ID is the hex SHA-256 of it.
type EnrollToken struct {
	ID        string    `json:"id"`
	SiteID    int64     `json:"site_id"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ErrConflict is returned when a name is already taken.
var ErrConflict = errors.New("name already in use")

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
	// NextSecret is a rotated secret the agent has not used yet; both are
	// accepted until it does.
	NextSecret      []byte    `json:"-"`
	RotateRequested bool      `json:"rotate_requested"`
	SecretRotatedAt time.Time `json:"secret_rotated_at"`
}

// HostSummary is a host joined with its site, for listings.
type HostSummary struct {
	Host
	SiteName string `json:"site_name"`
}

// Alert is an open or closed problem on a host, from a status check.
type Alert struct {
	ID           int64      `json:"id"`
	HostID       string     `json:"host_id"`
	Key          string     `json:"key"`
	Area         string     `json:"area"`
	Level        int        `json:"level"`
	Title        string     `json:"title"`
	Detail       string     `json:"detail"`
	OpenedAt     time.Time  `json:"opened_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	ClosedAt     *time.Time `json:"closed_at,omitempty"`
	AckedAt      *time.Time `json:"acked_at,omitempty"`
	SnoozedUntil *time.Time `json:"snoozed_until,omitempty"`
	// NotifiedLevel is the highest level a notification was sent for.
	NotifiedLevel int        `json:"notified_level"`
	NotifiedAt    *time.Time `json:"notified_at,omitempty"`
}

// AlertFilter selects alerts. Zero values match everything.
type AlertFilter struct {
	HostID      string
	OpenOnly    bool
	ClosedSince time.Time // include closed alerts closed after this time
	Limit       int
}

// Store is implemented by the SQLite store and the in-memory test store.
type Store interface {
	CreateSite(ctx context.Context, name string, now time.Time) (Site, error)
	ListSites(ctx context.Context) ([]Site, error)
	// RenameSite returns ErrNotFound or ErrConflict.
	RenameSite(ctx context.Context, id int64, name string) error

	// CreateEnrollToken stores the hash of a one-time enrollment token.
	CreateEnrollToken(ctx context.Context, siteID int64, tokenHash []byte, expires, now time.Time) error
	// ListEnrollTokens returns a site's unused tokens that have not expired.
	ListEnrollTokens(ctx context.Context, siteID int64, now time.Time) ([]EnrollToken, error)
	// DeleteEnrollToken removes an unused token; ErrNotFound if there is none.
	DeleteEnrollToken(ctx context.Context, siteID int64, tokenHash []byte) error
	// Enroll consumes a token and creates the host in one transaction.
	// It returns ErrTokenInvalid if the token is unknown, used or expired.
	Enroll(ctx context.Context, tokenHash []byte, h Host, now time.Time) (Host, error)

	GetHost(ctx context.Context, id string) (Host, error)
	ListHosts(ctx context.Context) ([]HostSummary, error)
	RevokeHost(ctx context.Context, id string) error

	// SetNextSecret stores a pending secret unless one is already pending,
	// and returns the pending secret (so a retried rotation gets the same).
	SetNextSecret(ctx context.Context, id string, secret []byte) ([]byte, error)
	// PromoteSecret makes the pending secret current and clears the
	// rotation request.
	PromoteSecret(ctx context.Context, id string, now time.Time) error
	// RequestRotation asks the agent to rotate its secret on its next run.
	RequestRotation(ctx context.Context, id string) error

	// SaveReport stores a report and updates the host's last seen time,
	// hostname and agent version.
	SaveReport(ctx context.Context, hostID, hostname, agentVersion string, received time.Time, raw []byte) error
	LatestReport(ctx context.Context, hostID string) (raw []byte, received time.Time, err error)
	// PruneReports deletes reports older than cutoff, always keeping the
	// latest report per host.
	PruneReports(ctx context.Context, cutoff time.Time) (int64, error)

	// SiteSettings returns the site's threshold overrides (JSON), or nil.
	SiteSettings(ctx context.Context, siteID int64) ([]byte, error)
	SetSiteSettings(ctx context.Context, siteID int64, settings []byte, now time.Time) error

	// SaveAlert inserts an alert (ID 0) or updates it, returning it.
	SaveAlert(ctx context.Context, a Alert) (Alert, error)
	GetAlert(ctx context.Context, id int64) (Alert, error)
	// ListAlerts returns open alerts, plus closed ones if ClosedSince is
	// set, newest first.
	ListAlerts(ctx context.Context, f AlertFilter) ([]Alert, error)

	// GetKV and SetKV keep small pieces of server state (release feed,
	// registry cache, last digest).
	GetKV(ctx context.Context, key string) ([]byte, error)
	SetKV(ctx context.Context, key string, value []byte, now time.Time) error

	// Backup writes a consistent copy of the database to path.
	Backup(ctx context.Context, path string) error
	Close() error
}
