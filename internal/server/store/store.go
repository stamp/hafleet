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

// Tag groups hosts (a customer, family, location). A host can have several.
type Tag struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

// EnrollToken describes an enrollment token. The token itself is never
// stored; ID is the hex SHA-256 of it. Name and Tags are given to the host
// that enrolls with it.
type EnrollToken struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Tags      []string   `json:"tags"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	HostID    string     `json:"host_id,omitempty"`
}

// Event is something that happened on a host, kept for the timelines.
type Event struct {
	ID     int64     `json:"id"`
	HostID string    `json:"host_id"`
	At     time.Time `json:"at"`
	Kind   string    `json:"kind"`   // EventUpdate, EventBackup
	Key    string    `json:"key"`    // component or backup location
	Detail string    `json:"detail"` // JSON
}

const (
	EventUpdate = "update"
	EventBackup = "backup"
)

// ErrConflict is returned when a name is already taken.
var ErrConflict = errors.New("name already in use")

// Host is a machine running an agent.
type Host struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"` // display name, set by the admin
	Tags         []string  `json:"tags"` // sorted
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

// HostSummary is a host as listed.
type HostSummary struct {
	Host
}

// DisplayName is the host's name, or its hostname when it has none.
func (h Host) DisplayName() string {
	if h.Name != "" {
		return h.Name
	}
	return h.Hostname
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

// User is a person who logs in to the portal, with passkeys or a login
// link.
type User struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Handle    []byte    `json:"-"` // WebAuthn user handle, random
	CreatedAt time.Time `json:"created_at"`
	Passkeys  int       `json:"passkeys"` // filled in by ListUsers and GetUser
}

// Passkey is a WebAuthn credential of a user.
type Passkey struct {
	ID        string     `json:"id"` // credential ID, base64url
	UserID    int64      `json:"user_id"`
	Data      []byte     `json:"-"` // the credential as JSON
	CreatedAt time.Time  `json:"created_at"`
	LastUsed  *time.Time `json:"last_used,omitempty"`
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
	ListTags(ctx context.Context) ([]Tag, error)
	// CreateTag returns ErrConflict if the name is taken.
	CreateTag(ctx context.Context, name string, now time.Time) (Tag, error)
	// RenameTag returns ErrNotFound or ErrConflict.
	RenameTag(ctx context.Context, id int64, name string) error
	// DeleteTag removes the tag from every host; ErrNotFound if unknown.
	DeleteTag(ctx context.Context, id int64) error
	// TagSettings returns the tag's threshold overrides (JSON), or nil.
	TagSettings(ctx context.Context, tagID int64) ([]byte, error)
	SetTagSettings(ctx context.Context, tagID int64, settings []byte, now time.Time) error

	// CreateEnrollToken stores the hash of a one-time enrollment token
	// with the name and tags the new host gets.
	CreateEnrollToken(ctx context.Context, tokenHash []byte, name string, tags []string, expires, now time.Time) error
	// ListEnrollTokens returns unused tokens that have not expired.
	ListEnrollTokens(ctx context.Context, now time.Time) ([]EnrollToken, error)
	// GetEnrollToken returns a token, used or not; ErrNotFound if unknown.
	GetEnrollToken(ctx context.Context, tokenHash []byte) (EnrollToken, error)
	// DeleteEnrollToken removes an unused token; ErrNotFound if there is none.
	DeleteEnrollToken(ctx context.Context, tokenHash []byte) error
	// Enroll consumes a token and creates the host, with the token's name
	// and tags (creating missing tags), in one transaction. It returns
	// ErrTokenInvalid if the token is unknown, used or expired.
	Enroll(ctx context.Context, tokenHash []byte, h Host, now time.Time) (Host, error)

	GetHost(ctx context.Context, id string) (Host, error)
	ListHosts(ctx context.Context) ([]HostSummary, error)
	RevokeHost(ctx context.Context, id string) error
	// SetHostName sets the display name; ErrNotFound if unknown.
	SetHostName(ctx context.Context, id, name string) error
	// SetHostTags replaces the host's tags, creating missing ones.
	SetHostTags(ctx context.Context, id string, tags []string, now time.Time) error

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

	// AddEvents stores events, skipping ones already stored (same host,
	// kind, key and time).
	AddEvents(ctx context.Context, events []Event) error
	// ListEvents returns a host's events since a time, oldest first.
	ListEvents(ctx context.Context, hostID string, since time.Time) ([]Event, error)
	// PruneEvents deletes events older than cutoff.
	PruneEvents(ctx context.Context, cutoff time.Time) (int64, error)

	// SaveAlert inserts an alert (ID 0) or updates it, returning it.
	SaveAlert(ctx context.Context, a Alert) (Alert, error)
	GetAlert(ctx context.Context, id int64) (Alert, error)
	// ListAlerts returns open alerts, plus closed ones if ClosedSince is
	// set, newest first.
	ListAlerts(ctx context.Context, f AlertFilter) ([]Alert, error)

	ListUsers(ctx context.Context) ([]User, error)
	GetUser(ctx context.Context, id int64) (User, error)
	GetUserByHandle(ctx context.Context, handle []byte) (User, error)
	// CreateUser returns ErrConflict if the name (any case) is taken.
	CreateUser(ctx context.Context, name string, handle []byte, now time.Time) (User, error)
	// DeleteUser removes the user with their passkeys and login links.
	DeleteUser(ctx context.Context, id int64) error

	ListPasskeys(ctx context.Context, userID int64) ([]Passkey, error)
	AddPasskey(ctx context.Context, p Passkey) error
	// UpdatePasskey stores the credential after a login (sign count).
	UpdatePasskey(ctx context.Context, id string, data []byte, used time.Time) error
	// DeletePasskey removes one of the user's passkeys; ErrNotFound if
	// the user has no such passkey.
	DeletePasskey(ctx context.Context, userID int64, id string) error

	// CreateLoginLink stores the hash of a single-use login link.
	CreateLoginLink(ctx context.Context, hash []byte, userID, createdBy int64, expires, now time.Time) error
	// PeekLoginLink returns the user a valid link logs in, without
	// using it; ErrNotFound if unknown, used or expired.
	PeekLoginLink(ctx context.Context, hash []byte, now time.Time) (User, error)
	// UseLoginLink consumes a link and returns its user; ErrNotFound if
	// unknown, used or expired.
	UseLoginLink(ctx context.Context, hash []byte, now time.Time) (User, error)

	// GetKV and SetKV keep small pieces of server state (release feed,
	// registry cache, last digest).
	GetKV(ctx context.Context, key string) ([]byte, error)
	SetKV(ctx context.Context, key string, value []byte, now time.Time) error

	// Backup writes a consistent copy of the database to path.
	Backup(ctx context.Context, path string) error
	Close() error
}
