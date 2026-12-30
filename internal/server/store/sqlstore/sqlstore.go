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
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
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

//go:embed schema_v4.sql
var schemaV4 string

//go:embed schema_v5.sql
var schemaV5 string

// latestVersion is the schema version this server writes.
const latestVersion = 5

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
	// A dedicated connection, so foreign keys can be off while tables that
	// others reference are rebuilt (DROP TABLE would otherwise cascade).
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	for _, m := range []struct {
		version int
		sql     string
	}{{1, schemaV1}, {2, schemaV2}, {3, schemaV3}, {4, schemaV4}, {5, schemaV5}} {
		if version >= m.version {
			continue
		}
		if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys = OFF"); err != nil {
			return err
		}
		if err := applyMigration(ctx, conn, m.version, m.sql); err != nil {
			_, _ = conn.ExecContext(ctx, "PRAGMA foreign_keys = ON")
			return err
		}
		if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys = ON"); err != nil {
			return err
		}
		version = m.version
	}
	return nil
}

func applyMigration(ctx context.Context, conn *sql.Conn, version int, script string) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, script); err != nil {
		return fmt.Errorf("apply schema v%d: %w", version, err)
	}
	rows, err := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	bad := rows.Next()
	rows.Close()
	if bad {
		return fmt.Errorf("apply schema v%d: foreign key check failed", version)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("apply schema v%d: %w", version, err)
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

// isUnique reports whether err is a UNIQUE constraint violation.
func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

func (s *Store) ListTags(ctx context.Context) ([]store.Tag, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, name, created_at FROM tags ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.Tag{}
	for rows.Next() {
		var t store.Tag
		var created int64
		if err := rows.Scan(&t.ID, &t.Name, &created); err != nil {
			return nil, err
		}
		t.CreatedAt = fromTS(created)
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) CreateTag(ctx context.Context, name string, now time.Time) (store.Tag, error) {
	res, err := s.db.ExecContext(ctx, "INSERT INTO tags (name, created_at) VALUES (?, ?)", name, ts(now))
	if isUnique(err) {
		return store.Tag{}, store.ErrConflict
	}
	if err != nil {
		return store.Tag{}, fmt.Errorf("create tag: %w", err)
	}
	id, err := res.LastInsertId()
	return store.Tag{ID: id, Name: name, CreatedAt: now.UTC()}, err
}

func (s *Store) RenameTag(ctx context.Context, id int64, name string) error {
	res, err := s.db.ExecContext(ctx, "UPDATE tags SET name = ? WHERE id = ?", name, id)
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

func (s *Store) DeleteTag(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM tags WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) TagSettings(ctx context.Context, id int64) ([]byte, error) {
	var b []byte
	err := s.db.QueryRowContext(ctx,
		"SELECT ts.settings FROM tags t LEFT JOIN tag_settings ts ON ts.tag_id = t.id WHERE t.id = ?", id).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return b, err
}

func (s *Store) SetTagSettings(ctx context.Context, id int64, b []byte, now time.Time) error {
	if _, err := s.TagSettings(ctx, id); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO tag_settings (tag_id, settings, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT (tag_id) DO UPDATE SET settings = excluded.settings, updated_at = excluded.updated_at`,
		id, b, ts(now))
	return err
}

func normTags(tags []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// setHostTags replaces a host's tags, creating missing ones.
func setHostTags(ctx context.Context, tx execer, id string, tags []string, now time.Time) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM host_tags WHERE host_id = ?", id); err != nil {
		return err
	}
	for _, name := range normTags(tags) {
		if _, err := tx.ExecContext(ctx, "INSERT INTO tags (name, created_at) VALUES (?, ?) ON CONFLICT (name) DO NOTHING", name, ts(now)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO host_tags (host_id, tag_id) SELECT ?, id FROM tags WHERE name = ?", id, name); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) SetHostTags(ctx context.Context, id string, tags []string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var one int
	if err := tx.QueryRowContext(ctx, "SELECT 1 FROM hosts WHERE id = ?", id).Scan(&one); errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	} else if err != nil {
		return err
	}
	if err := setHostTags(ctx, tx, id, tags, now); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SetHostName(ctx context.Context, id, name string) error {
	res, err := s.db.ExecContext(ctx, "UPDATE hosts SET name = ? WHERE id = ?", name, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

const tokenColumns = "token_hash, name, tags, created_at, expires_at, used_at, host_id"

func scanToken(sc interface{ Scan(...any) error }) (store.EnrollToken, error) {
	var t store.EnrollToken
	var hash []byte
	var tags string
	var created, expires int64
	var used sql.NullInt64
	var hostID sql.NullString
	if err := sc.Scan(&hash, &t.Name, &tags, &created, &expires, &used, &hostID); err != nil {
		return t, err
	}
	t.ID, t.CreatedAt, t.ExpiresAt, t.HostID = hex.EncodeToString(hash), fromTS(created), fromTS(expires), hostID.String
	if used.Valid {
		u := fromTS(used.Int64)
		t.UsedAt = &u
	}
	if err := json.Unmarshal([]byte(tags), &t.Tags); err != nil || t.Tags == nil {
		t.Tags = []string{}
	}
	return t, nil
}

func (s *Store) CreateEnrollToken(ctx context.Context, hash []byte, name string, tags []string, expires, now time.Time) error {
	b, _ := json.Marshal(normTags(tags))
	_, err := s.db.ExecContext(ctx,
		"INSERT INTO enroll_tokens (token_hash, name, tags, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
		hash, name, string(b), ts(now), ts(expires))
	return err
}

func (s *Store) ListEnrollTokens(ctx context.Context, now time.Time) ([]store.EnrollToken, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+tokenColumns+" FROM enroll_tokens WHERE used_at IS NULL AND expires_at > ? ORDER BY created_at DESC", ts(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.EnrollToken
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) GetEnrollToken(ctx context.Context, hash []byte) (store.EnrollToken, error) {
	t, err := scanToken(s.db.QueryRowContext(ctx, "SELECT "+tokenColumns+" FROM enroll_tokens WHERE token_hash = ?", hash))
	if errors.Is(err, sql.ErrNoRows) {
		return t, store.ErrNotFound
	}
	return t, err
}

func (s *Store) DeleteEnrollToken(ctx context.Context, hash []byte) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM enroll_tokens WHERE token_hash = ? AND used_at IS NULL", hash)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) Enroll(ctx context.Context, hash []byte, h store.Host, now time.Time) (store.Host, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return store.Host{}, err
	}
	defer tx.Rollback()

	var tags string
	err = tx.QueryRowContext(ctx,
		`UPDATE enroll_tokens SET used_at = ?, host_id = ?
		 WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
		 RETURNING name, tags`,
		ts(now), h.ID, hash, ts(now)).Scan(&h.Name, &tags)
	if errors.Is(err, sql.ErrNoRows) {
		return store.Host{}, store.ErrTokenInvalid
	}
	if err != nil {
		return store.Host{}, fmt.Errorf("consume token: %w", err)
	}
	if err := json.Unmarshal([]byte(tags), &h.Tags); err != nil {
		h.Tags = nil
	}
	h.Tags = normTags(h.Tags)
	h.CreatedAt = now.UTC()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO hosts (id, name, hostname, kind, agent_version, secret, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		h.ID, h.Name, h.Hostname, h.Kind, h.AgentVersion, h.Secret, ts(now)); err != nil {
		return store.Host{}, fmt.Errorf("create host: %w", err)
	}
	if err := setHostTags(ctx, tx, h.ID, h.Tags, now); err != nil {
		return store.Host{}, fmt.Errorf("tag host: %w", err)
	}
	return h, tx.Commit()
}

const hostColumns = "h.id, h.name, h.hostname, h.kind, h.agent_version, h.secret, h.created_at, h.last_seen, h.revoked, h.next_secret, h.rotate_requested, h.secret_rotated_at, " +
	"(SELECT json_group_array(name) FROM (SELECT t.name FROM host_tags ht JOIN tags t ON t.id = ht.tag_id WHERE ht.host_id = h.id ORDER BY t.name))"

func scanHost(sc interface{ Scan(...any) error }) (store.Host, error) {
	var h store.Host
	var created, seen, rotated int64
	var revoked, rotate int
	var tags string
	if err := sc.Scan(&h.ID, &h.Name, &h.Hostname, &h.Kind, &h.AgentVersion, &h.Secret, &created, &seen, &revoked,
		&h.NextSecret, &rotate, &rotated, &tags); err != nil {
		return store.Host{}, err
	}
	h.CreatedAt, h.LastSeen, h.Revoked = fromTS(created), fromTS(seen), revoked != 0
	h.RotateRequested, h.SecretRotatedAt = rotate != 0, fromTS(rotated)
	if err := json.Unmarshal([]byte(tags), &h.Tags); err != nil || h.Tags == nil {
		h.Tags = []string{}
	}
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
		"SELECT "+hostColumns+" FROM hosts h ORDER BY lower(CASE WHEN h.name = '' THEN h.hostname ELSE h.name END), h.id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.HostSummary
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, store.HostSummary{Host: h})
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

func (s *Store) AddEvents(ctx context.Context, events []store.Event) error {
	if len(events) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, e := range events {
		if e.Detail == "" {
			e.Detail = "{}"
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO events (host_id, at, kind, key, detail) VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT (host_id, kind, key, at) DO NOTHING`,
			e.HostID, ts(e.At), e.Kind, e.Key, e.Detail); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListEvents(ctx context.Context, hostID string, since time.Time) ([]store.Event, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT id, host_id, at, kind, key, detail FROM events WHERE host_id = ? AND at >= ? ORDER BY at, id", hostID, ts(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Event
	for rows.Next() {
		var e store.Event
		var at int64
		if err := rows.Scan(&e.ID, &e.HostID, &at, &e.Kind, &e.Key, &e.Detail); err != nil {
			return nil, err
		}
		e.At = fromTS(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) PruneEvents(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, "DELETE FROM events WHERE at < ?", ts(cutoff))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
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

// --- users ------------------------------------------------------------------

const userColumns = "id, name, handle, created_at, (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = users.id)"

func scanUser(sc interface{ Scan(...any) error }) (store.User, error) {
	var u store.User
	var created int64
	if err := sc.Scan(&u.ID, &u.Name, &u.Handle, &created, &u.Passkeys); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return u, store.ErrNotFound
		}
		return u, err
	}
	u.CreatedAt = fromTS(created)
	return u, nil
}

func (s *Store) ListUsers(ctx context.Context) ([]store.User, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+userColumns+" FROM users ORDER BY name COLLATE NOCASE")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) GetUser(ctx context.Context, id int64) (store.User, error) {
	return scanUser(s.db.QueryRowContext(ctx, "SELECT "+userColumns+" FROM users WHERE id = ?", id))
}

func (s *Store) GetUserByHandle(ctx context.Context, handle []byte) (store.User, error) {
	return scanUser(s.db.QueryRowContext(ctx, "SELECT "+userColumns+" FROM users WHERE handle = ?", handle))
}

func (s *Store) CreateUser(ctx context.Context, name string, handle []byte, now time.Time) (store.User, error) {
	res, err := s.db.ExecContext(ctx, "INSERT INTO users (name, handle, created_at) VALUES (?, ?, ?)", name, handle, ts(now))
	if isUnique(err) {
		return store.User{}, store.ErrConflict
	}
	if err != nil {
		return store.User{}, err
	}
	id, _ := res.LastInsertId()
	return store.User{ID: id, Name: name, Handle: handle, CreatedAt: fromTS(ts(now))}, nil
}

func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM users WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) ListPasskeys(ctx context.Context, userID int64) ([]store.Passkey, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT id, user_id, data, created_at, last_used FROM passkeys WHERE user_id = ? ORDER BY created_at", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Passkey
	for rows.Next() {
		var p store.Passkey
		var data string
		var created int64
		var used sql.NullInt64
		if err := rows.Scan(&p.ID, &p.UserID, &data, &created, &used); err != nil {
			return nil, err
		}
		p.Data, p.CreatedAt = []byte(data), fromTS(created)
		if used.Valid {
			t := fromTS(used.Int64)
			p.LastUsed = &t
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) AddPasskey(ctx context.Context, p store.Passkey) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO passkeys (id, user_id, data, created_at) VALUES (?, ?, ?, ?)",
		p.ID, p.UserID, string(p.Data), ts(p.CreatedAt))
	if isUnique(err) {
		return store.ErrConflict
	}
	return err
}

func (s *Store) UpdatePasskey(ctx context.Context, id string, data []byte, used time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE passkeys SET data = ?, last_used = ? WHERE id = ?", string(data), ts(used), id)
	return err
}

func (s *Store) DeletePasskey(ctx context.Context, userID int64, id string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM passkeys WHERE id = ? AND user_id = ?", id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) CreateLoginLink(ctx context.Context, hash []byte, userID, createdBy int64, expires, now time.Time) error {
	if _, err := s.db.ExecContext(ctx, "DELETE FROM login_links WHERE expires_at <= ?", ts(now)); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		"INSERT INTO login_links (hash, user_id, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
		hash, userID, createdBy, ts(now), ts(expires))
	return err
}

func (s *Store) PeekLoginLink(ctx context.Context, hash []byte, now time.Time) (store.User, error) {
	return scanUser(s.db.QueryRowContext(ctx, "SELECT "+userColumns+
		" FROM users WHERE id = (SELECT user_id FROM login_links WHERE hash = ? AND expires_at > ?)", hash, ts(now)))
}

func (s *Store) UseLoginLink(ctx context.Context, hash []byte, now time.Time) (store.User, error) {
	var id int64
	// DELETE … RETURNING: a link works once, also with concurrent requests.
	err := s.db.QueryRowContext(ctx, "DELETE FROM login_links WHERE hash = ? AND expires_at > ? RETURNING user_id", hash, ts(now)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return store.User{}, store.ErrNotFound
	}
	if err != nil {
		return store.User{}, err
	}
	return s.GetUser(ctx, id)
}
