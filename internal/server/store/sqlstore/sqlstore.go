// Package sqlstore implements store.Store on SQLite via database/sql.
//
// The driver (modernc.org/sqlite, pure Go) is registered in driver.go so
// the server stays a static binary without CGO.
package sqlstore

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/stamp/hafleet/internal/server/store"
)

//go:embed schema.sql
var schemaV1 string

// Store is a SQLite-backed store.Store.
type Store struct {
	db *sql.DB
}

var _ store.Store = (*Store)(nil)

// DSN returns the modernc.org/sqlite connection string for path, with WAL,
// a busy timeout and foreign keys enabled.
func DSN(path string) string {
	q := url.Values{}
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "synchronous(NORMAL)")
	return "file:" + path + "?" + q.Encode()
}

// Open opens (and migrates) the database at path.
func Open(ctx context.Context, path string) (*Store, error) {
	db, err := sql.Open(driverName, DSN(path))
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	s, err := New(ctx, db)
	if err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// New wraps an already opened database and applies migrations.
func New(ctx context.Context, db *sql.DB) (*Store, error) {
	// One connection: the load is tiny and it removes SQLITE_BUSY between
	// our own connections entirely.
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate(ctx context.Context) error {
	var version int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if version == 0 {
		if _, err := s.db.ExecContext(ctx, schemaV1); err != nil {
			return fmt.Errorf("apply schema v1: %w", err)
		}
		version = 1
	}
	if version != 1 {
		return fmt.Errorf("database schema version %d is newer than this server supports", version)
	}
	return nil
}

func ts(t time.Time) int64 { return t.UnixNano() }

func fromTS(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

func (s *Store) CreateSite(ctx context.Context, name string, now time.Time) (store.Site, error) {
	res, err := s.db.ExecContext(ctx, "INSERT INTO sites (name, created_at) VALUES (?, ?)", name, ts(now))
	if err != nil {
		return store.Site{}, fmt.Errorf("create site: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return store.Site{}, err
	}
	return store.Site{ID: id, Name: name, CreatedAt: now.UTC()}, nil
}

func (s *Store) ListSites(ctx context.Context) ([]store.Site, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, name, created_at FROM sites ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Site
	for rows.Next() {
		var site store.Site
		var created int64
		if err := rows.Scan(&site.ID, &site.Name, &created); err != nil {
			return nil, err
		}
		site.CreatedAt = fromTS(created)
		out = append(out, site)
	}
	return out, rows.Err()
}

func (s *Store) CreateEnrollToken(ctx context.Context, siteID int64, hash []byte, expires, now time.Time) error {
	var exists int
	err := s.db.QueryRowContext(ctx, "SELECT 1 FROM sites WHERE id = ?", siteID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT INTO enroll_tokens (token_hash, site_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
		hash, siteID, ts(now), ts(expires))
	return err
}

func (s *Store) Enroll(ctx context.Context, hash []byte, h store.Host, now time.Time) (store.Host, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return store.Host{}, err
	}
	defer tx.Rollback()

	err = tx.QueryRowContext(ctx,
		`UPDATE enroll_tokens SET used_at = ?
		 WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
		 RETURNING site_id`,
		ts(now), hash, ts(now)).Scan(&h.SiteID)
	if errors.Is(err, sql.ErrNoRows) {
		return store.Host{}, store.ErrTokenInvalid
	}
	if err != nil {
		return store.Host{}, fmt.Errorf("consume token: %w", err)
	}

	h.CreatedAt = now.UTC()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO hosts (id, site_id, hostname, kind, agent_version, secret, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		h.ID, h.SiteID, h.Hostname, h.Kind, h.AgentVersion, h.Secret, ts(now)); err != nil {
		return store.Host{}, fmt.Errorf("create host: %w", err)
	}
	return h, tx.Commit()
}

const hostColumns = "h.id, h.site_id, h.hostname, h.kind, h.agent_version, h.secret, h.created_at, h.last_seen, h.revoked"

func scanHost(sc interface{ Scan(...any) error }, extra ...any) (store.Host, error) {
	var h store.Host
	var created, seen int64
	var revoked int
	dest := append([]any{&h.ID, &h.SiteID, &h.Hostname, &h.Kind, &h.AgentVersion, &h.Secret, &created, &seen, &revoked}, extra...)
	if err := sc.Scan(dest...); err != nil {
		return store.Host{}, err
	}
	h.CreatedAt, h.LastSeen, h.Revoked = fromTS(created), fromTS(seen), revoked != 0
	return h, nil
}

func (s *Store) GetHost(ctx context.Context, id string) (store.Host, error) {
	h, err := scanHost(s.db.QueryRowContext(ctx, "SELECT "+hostColumns+" FROM hosts h WHERE h.id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return store.Host{}, store.ErrNotFound
	}
	return h, err
}

func (s *Store) ListHosts(ctx context.Context) ([]store.HostSummary, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+hostColumns+", s.name FROM hosts h JOIN sites s ON s.id = h.site_id ORDER BY s.name, h.hostname")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.HostSummary
	for rows.Next() {
		var site string
		h, err := scanHost(rows, &site)
		if err != nil {
			return nil, err
		}
		out = append(out, store.HostSummary{Host: h, SiteName: site})
	}
	return out, rows.Err()
}

func (s *Store) RevokeHost(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, "UPDATE hosts SET revoked = 1 WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) SaveReport(ctx context.Context, hostID, hostname, agentVersion string, received time.Time, raw []byte) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx,
		"UPDATE hosts SET last_seen = ?, hostname = ?, agent_version = ? WHERE id = ?",
		ts(received), hostname, agentVersion, hostID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO reports (host_id, received_at, body) VALUES (?, ?, ?)",
		hostID, ts(received), raw); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) LatestReport(ctx context.Context, hostID string) ([]byte, time.Time, error) {
	var raw []byte
	var received int64
	err := s.db.QueryRowContext(ctx,
		"SELECT body, received_at FROM reports WHERE host_id = ? ORDER BY id DESC LIMIT 1", hostID).
		Scan(&raw, &received)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, time.Time{}, store.ErrNotFound
	}
	return raw, fromTS(received), err
}

func (s *Store) PruneReports(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM reports
		 WHERE received_at < ?
		   AND id NOT IN (SELECT MAX(id) FROM reports GROUP BY host_id)`, ts(cutoff))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Backup writes a consistent snapshot with VACUUM INTO. The target file
// must not exist.
func (s *Store) Backup(ctx context.Context, path string) error {
	_, err := s.db.ExecContext(ctx, "VACUUM INTO ?", path)
	return err
}

func (s *Store) Close() error { return s.db.Close() }
