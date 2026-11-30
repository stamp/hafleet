// Package sqlstore implements store.Store on SQLite via database/sql.
//
// The driver (modernc.org/sqlite, pure Go) is registered in driver.go so
// the server stays a static binary without CGO.
package sqlstore

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/stamp/hafleet/internal/server/store"
)

//go:embed schema.sql
var schemaV1 string

//go:embed schema_v2.sql
var schemaV2 string

//go:embed schema_v3.sql
var schemaV3 string

// latestVersion is the schema version this server writes.
const latestVersion = 3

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
	if version > latestVersion {
		return fmt.Errorf("database schema version %d is newer than this server supports", version)
	}
	for _, m := range []struct {
		version int
		sql     string
	}{{1, schemaV1}, {2, schemaV2}, {3, schemaV3}} {
		if version >= m.version {
			continue
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			tx.Rollback()
			return fmt.Errorf("apply schema v%d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("apply schema v%d: %w", m.version, err)
		}
		version = m.version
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
		if isUnique(err) {
			return store.Site{}, store.ErrConflict
		}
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

// isUnique reports whether err is a UNIQUE constraint violation.
func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

func (s *Store) RenameSite(ctx context.Context, id int64, name string) error {
	res, err := s.db.ExecContext(ctx, "UPDATE sites SET name = ? WHERE id = ?", name, id)
	if isUnique(err) {
		return store.ErrConflict
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) ListEnrollTokens(ctx context.Context, siteID int64, now time.Time) ([]store.EnrollToken, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT token_hash, created_at, expires_at FROM enroll_tokens
		 WHERE site_id = ? AND used_at IS NULL AND expires_at > ?
		 ORDER BY created_at DESC`, siteID, ts(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.EnrollToken
	for rows.Next() {
		var hash []byte
		var created, expires int64
		if err := rows.Scan(&hash, &created, &expires); err != nil {
			return nil, err
		}
		out = append(out, store.EnrollToken{ID: hex.EncodeToString(hash), SiteID: siteID, CreatedAt: fromTS(created), ExpiresAt: fromTS(expires)})
	}
	return out, rows.Err()
}

func (s *Store) DeleteEnrollToken(ctx context.Context, siteID int64, hash []byte) error {
	res, err := s.db.ExecContext(ctx,
		"DELETE FROM enroll_tokens WHERE site_id = ? AND token_hash = ? AND used_at IS NULL", siteID, hash)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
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

const hostColumns = "h.id, h.site_id, h.hostname, h.kind, h.agent_version, h.secret, h.created_at, h.last_seen, h.revoked, h.next_secret, h.rotate_requested, h.secret_rotated_at"

func scanHost(sc interface{ Scan(...any) error }, extra ...any) (store.Host, error) {
	var h store.Host
	var created, seen, rotated int64
	var revoked, rotate int
	dest := append([]any{&h.ID, &h.SiteID, &h.Hostname, &h.Kind, &h.AgentVersion, &h.Secret, &created, &seen, &revoked,
		&h.NextSecret, &rotate, &rotated}, extra...)
	if err := sc.Scan(dest...); err != nil {
		return store.Host{}, err
	}
	h.CreatedAt, h.LastSeen, h.Revoked = fromTS(created), fromTS(seen), revoked != 0
	h.RotateRequested, h.SecretRotatedAt = rotate != 0, fromTS(rotated)
	return h, nil
}

func (s *Store) SetNextSecret(ctx context.Context, id string, secret []byte) ([]byte, error) {
	res, err := s.db.ExecContext(ctx, "UPDATE hosts SET next_secret = ? WHERE id = ? AND next_secret IS NULL", secret, id)
	if err != nil {
		return nil, err
	}
	_ = res
	var next []byte
	err = s.db.QueryRowContext(ctx, "SELECT next_secret FROM hosts WHERE id = ?", id).Scan(&next)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return next, err
}

func (s *Store) PromoteSecret(ctx context.Context, id string, now time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET secret = next_secret, next_secret = NULL, rotate_requested = 0, secret_rotated_at = ?
		 WHERE id = ? AND next_secret IS NOT NULL`, ts(now), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err := s.GetHost(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) RequestRotation(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, "UPDATE hosts SET rotate_requested = 1 WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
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

func (s *Store) SiteSettings(ctx context.Context, siteID int64) ([]byte, error) {
	var exists int
	if err := s.db.QueryRowContext(ctx, "SELECT 1 FROM sites WHERE id = ?", siteID).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	} else if err != nil {
		return nil, err
	}
	var b []byte
	err := s.db.QueryRowContext(ctx, "SELECT settings FROM site_settings WHERE site_id = ?", siteID).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return b, err
}

func (s *Store) SetSiteSettings(ctx context.Context, siteID int64, b []byte, now time.Time) error {
	var exists int
	if err := s.db.QueryRowContext(ctx, "SELECT 1 FROM sites WHERE id = ?", siteID).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	} else if err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO site_settings (site_id, settings, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(site_id) DO UPDATE SET settings = excluded.settings, updated_at = excluded.updated_at`,
		siteID, b, ts(now))
	return err
}

func nullTS(t *time.Time) any {
	if t == nil {
		return nil
	}
	return ts(*t)
}

func fromNullTS(n sql.NullInt64) *time.Time {
	if !n.Valid {
		return nil
	}
	t := fromTS(n.Int64)
	return &t
}

const alertColumns = "id, host_id, key, area, level, title, detail, opened_at, updated_at, closed_at, acked_at, snoozed_until, notified_level, notified_at"

func scanAlert(sc interface{ Scan(...any) error }) (store.Alert, error) {
	var a store.Alert
	var opened, updated int64
	var closed, acked, snoozed, notified sql.NullInt64
	if err := sc.Scan(&a.ID, &a.HostID, &a.Key, &a.Area, &a.Level, &a.Title, &a.Detail,
		&opened, &updated, &closed, &acked, &snoozed, &a.NotifiedLevel, &notified); err != nil {
		return store.Alert{}, err
	}
	a.OpenedAt, a.UpdatedAt = fromTS(opened), fromTS(updated)
	a.ClosedAt, a.AckedAt, a.SnoozedUntil, a.NotifiedAt = fromNullTS(closed), fromNullTS(acked), fromNullTS(snoozed), fromNullTS(notified)
	return a, nil
}

func (s *Store) SaveAlert(ctx context.Context, a store.Alert) (store.Alert, error) {
	if a.ID == 0 {
		res, err := s.db.ExecContext(ctx,
			`INSERT INTO alerts (host_id, key, area, level, title, detail, opened_at, updated_at, closed_at, acked_at, snoozed_until, notified_level, notified_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			a.HostID, a.Key, a.Area, a.Level, a.Title, a.Detail, ts(a.OpenedAt), ts(a.UpdatedAt),
			nullTS(a.ClosedAt), nullTS(a.AckedAt), nullTS(a.SnoozedUntil), a.NotifiedLevel, nullTS(a.NotifiedAt))
		if err != nil {
			if strings.Contains(err.Error(), "FOREIGN KEY") {
				return store.Alert{}, store.ErrNotFound
			}
			return store.Alert{}, fmt.Errorf("insert alert: %w", err)
		}
		a.ID, err = res.LastInsertId()
		return a, err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE alerts SET level = ?, title = ?, detail = ?, updated_at = ?, closed_at = ?, acked_at = ?,
		 snoozed_until = ?, notified_level = ?, notified_at = ? WHERE id = ?`,
		a.Level, a.Title, a.Detail, ts(a.UpdatedAt), nullTS(a.ClosedAt), nullTS(a.AckedAt),
		nullTS(a.SnoozedUntil), a.NotifiedLevel, nullTS(a.NotifiedAt), a.ID)
	if err != nil {
		return store.Alert{}, fmt.Errorf("update alert: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.Alert{}, store.ErrNotFound
	}
	return a, nil
}

func (s *Store) GetAlert(ctx context.Context, id int64) (store.Alert, error) {
	a, err := scanAlert(s.db.QueryRowContext(ctx, "SELECT "+alertColumns+" FROM alerts WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return store.Alert{}, store.ErrNotFound
	}
	return a, err
}

func (s *Store) ListAlerts(ctx context.Context, f store.AlertFilter) ([]store.Alert, error) {
	q := "SELECT " + alertColumns + " FROM alerts WHERE 1=1"
	var args []any
	if f.HostID != "" {
		q += " AND host_id = ?"
		args = append(args, f.HostID)
	}
	if f.OpenOnly || f.ClosedSince.IsZero() {
		q += " AND closed_at IS NULL"
	} else {
		q += " AND (closed_at IS NULL OR closed_at >= ?)"
		args = append(args, ts(f.ClosedSince))
	}
	q += " ORDER BY id DESC"
	if f.Limit > 0 {
		q += " LIMIT ?"
		args = append(args, f.Limit)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Alert
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) GetKV(ctx context.Context, key string) ([]byte, error) {
	var b []byte
	err := s.db.QueryRowContext(ctx, "SELECT value FROM kv WHERE key = ?", key).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return b, err
}

func (s *Store) SetKV(ctx context.Context, key string, value []byte, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO kv (key, value, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, ts(now))
	return err
}

// Backup writes a consistent snapshot with VACUUM INTO. The target file
// must not exist.
func (s *Store) Backup(ctx context.Context, path string) error {
	_, err := s.db.ExecContext(ctx, "VACUUM INTO ?", path)
	return err
}

func (s *Store) Close() error { return s.db.Close() }
