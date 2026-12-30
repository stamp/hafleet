// Package memstore is an in-memory store.Store for tests.
package memstore

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/stamp/hafleet/internal/server/store"
)

type token struct {
	hash    []byte
	name    string
	tags    []string
	created time.Time
	expires time.Time
	usedAt  *time.Time
	hostID  string
}

type rep struct {
	hostID   string
	received time.Time
	raw      []byte
}

// Store is safe for concurrent use.
type Store struct {
	mu       sync.Mutex
	nextID   int64
	tags     map[int64]store.Tag
	hostTags map[string]map[int64]bool
	tokens   []*token
	hosts    map[string]store.Host
	reports  []rep
	settings map[int64][]byte
	alerts   []store.Alert
	events   []store.Event
	kv       map[string][]byte
	users    map[int64]store.User
	passkeys []store.Passkey
	links    map[string]memLink
}

type memLink struct {
	userID  int64
	expires time.Time
}

var _ store.Store = (*Store)(nil)

func New() *Store {
	return &Store{tags: map[int64]store.Tag{}, hostTags: map[string]map[int64]bool{}, hosts: map[string]store.Host{},
		settings: map[int64][]byte{}, kv: map[string][]byte{}, users: map[int64]store.User{}, links: map[string]memLink{}}
}

func (s *Store) ListTags(context.Context) ([]store.Tag, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]store.Tag, 0, len(s.tags))
	for _, t := range s.tags {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// tagID finds or creates a tag; s.mu must be held.
func (s *Store) tagID(name string, now time.Time) int64 {
	for _, t := range s.tags {
		if t.Name == name {
			return t.ID
		}
	}
	s.nextID++
	s.tags[s.nextID] = store.Tag{ID: s.nextID, Name: name, CreatedAt: now}
	return s.nextID
}

func (s *Store) CreateTag(_ context.Context, name string, now time.Time) (store.Tag, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tags {
		if t.Name == name {
			return store.Tag{}, store.ErrConflict
		}
	}
	return s.tags[s.tagID(name, now)], nil
}

func (s *Store) RenameTag(_ context.Context, id int64, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tags[id]
	if !ok {
		return store.ErrNotFound
	}
	for _, o := range s.tags {
		if o.ID != id && o.Name == name {
			return store.ErrConflict
		}
	}
	t.Name = name
	s.tags[id] = t
	return nil
}

func (s *Store) DeleteTag(_ context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tags[id]; !ok {
		return store.ErrNotFound
	}
	delete(s.tags, id)
	delete(s.settings, id)
	for _, m := range s.hostTags {
		delete(m, id)
	}
	return nil
}

func (s *Store) TagSettings(_ context.Context, id int64) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tags[id]; !ok {
		return nil, store.ErrNotFound
	}
	return append([]byte(nil), s.settings[id]...), nil
}

func (s *Store) SetTagSettings(_ context.Context, id int64, b []byte, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tags[id]; !ok {
		return store.ErrNotFound
	}
	s.settings[id] = append([]byte(nil), b...)
	return nil
}

func (t *token) view() store.EnrollToken {
	return store.EnrollToken{ID: hex.EncodeToString(t.hash), Name: t.name, Tags: append([]string{}, t.tags...),
		CreatedAt: t.created, ExpiresAt: t.expires, UsedAt: t.usedAt, HostID: t.hostID}
}

func (s *Store) CreateEnrollToken(_ context.Context, hash []byte, name string, tags []string, expires, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = append(s.tokens, &token{hash: hash, name: name, tags: normTags(tags), created: now, expires: expires})
	return nil
}

func (s *Store) ListEnrollTokens(_ context.Context, now time.Time) ([]store.EnrollToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.EnrollToken
	for _, t := range s.tokens {
		if t.usedAt == nil && now.Before(t.expires) {
			out = append(out, t.view())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) GetEnrollToken(_ context.Context, hash []byte) (store.EnrollToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tokens {
		if bytes.Equal(t.hash, hash) {
			return t.view(), nil
		}
	}
	return store.EnrollToken{}, store.ErrNotFound
}

func (s *Store) DeleteEnrollToken(_ context.Context, hash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, t := range s.tokens {
		if t.usedAt == nil && bytes.Equal(t.hash, hash) {
			s.tokens = append(s.tokens[:i], s.tokens[i+1:]...)
			return nil
		}
	}
	return store.ErrNotFound
}

func (s *Store) Enroll(_ context.Context, hash []byte, h store.Host, now time.Time) (store.Host, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tokens {
		if bytes.Equal(t.hash, hash) {
			if t.usedAt != nil || !now.Before(t.expires) {
				return store.Host{}, store.ErrTokenInvalid
			}
			used := now
			t.usedAt, t.hostID = &used, h.ID
			h.Name, h.CreatedAt = t.name, now
			s.hosts[h.ID] = h
			s.setTags(h.ID, t.tags, now)
			return s.withTags(h), nil
		}
	}
	return store.Host{}, store.ErrTokenInvalid
}

// setTags and withTags need s.mu held.
func (s *Store) setTags(id string, tags []string, now time.Time) {
	m := map[int64]bool{}
	for _, name := range normTags(tags) {
		m[s.tagID(name, now)] = true
	}
	s.hostTags[id] = m
}

func (s *Store) withTags(h store.Host) store.Host {
	h.Tags = []string{}
	for id := range s.hostTags[h.ID] {
		h.Tags = append(h.Tags, s.tags[id].Name)
	}
	sort.Strings(h.Tags)
	return h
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

func (s *Store) SetHostName(_ context.Context, id, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.hosts[id]
	if !ok {
		return store.ErrNotFound
	}
	h.Name = name
	s.hosts[id] = h
	return nil
}

func (s *Store) SetHostTags(_ context.Context, id string, tags []string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.hosts[id]; !ok {
		return store.ErrNotFound
	}
	s.setTags(id, tags, now)
	return nil
}

func (s *Store) AddEvents(_ context.Context, events []store.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
outer:
	for _, e := range events {
		for _, o := range s.events {
			if o.HostID == e.HostID && o.Kind == e.Kind && o.Key == e.Key && o.At.Equal(e.At) {
				continue outer
			}
		}
		s.nextID++
		e.ID = s.nextID
		if e.Detail == "" {
			e.Detail = "{}"
		}
		s.events = append(s.events, e)
	}
	return nil
}

func (s *Store) ListEvents(_ context.Context, hostID string, since time.Time) ([]store.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.Event
	for _, e := range s.events {
		if e.HostID == hostID && !e.At.Before(since) {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out, nil
}

func (s *Store) PruneEvents(_ context.Context, cutoff time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var kept []store.Event
	var n int64
	for _, e := range s.events {
		if e.At.Before(cutoff) {
			n++
			continue
		}
		kept = append(kept, e)
	}
	s.events = kept
	return n, nil
}

func (s *Store) GetHost(_ context.Context, id string) (store.Host, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.hosts[id]
	if !ok {
		return store.Host{}, store.ErrNotFound
	}
	return s.withTags(h), nil
}

func (s *Store) ListHosts(context.Context) ([]store.HostSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]store.HostSummary, 0, len(s.hosts))
	for _, h := range s.hosts {
		out = append(out, store.HostSummary{Host: s.withTags(h)})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].DisplayName()), strings.ToLower(out[j].DisplayName())
		if a != b {
			return a < b
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (s *Store) RevokeHost(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.hosts[id]
	if !ok {
		return store.ErrNotFound
	}
	h.Revoked = true
	s.hosts[id] = h
	return nil
}

func (s *Store) SetNextSecret(_ context.Context, id string, secret []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.hosts[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	if h.NextSecret == nil {
		h.NextSecret = append([]byte(nil), secret...)
		s.hosts[id] = h
	}
	return append([]byte(nil), h.NextSecret...), nil
}

func (s *Store) PromoteSecret(_ context.Context, id string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.hosts[id]
	if !ok {
		return store.ErrNotFound
	}
	if h.NextSecret == nil {
		return nil
	}
	h.Secret, h.NextSecret, h.RotateRequested, h.SecretRotatedAt = h.NextSecret, nil, false, now
	s.hosts[id] = h
	return nil
}

func (s *Store) RequestRotation(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.hosts[id]
	if !ok {
		return store.ErrNotFound
	}
	h.RotateRequested = true
	s.hosts[id] = h
	return nil
}

func (s *Store) SaveReport(_ context.Context, hostID, hostname, agentVersion string, received time.Time, raw []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.hosts[hostID]
	if !ok {
		return store.ErrNotFound
	}
	h.LastSeen, h.Hostname, h.AgentVersion = received, hostname, agentVersion
	s.hosts[hostID] = h
	s.reports = append(s.reports, rep{hostID: hostID, received: received, raw: append([]byte(nil), raw...)})
	return nil
}

func (s *Store) LatestReport(_ context.Context, hostID string) ([]byte, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.reports) - 1; i >= 0; i-- {
		if s.reports[i].hostID == hostID {
			return s.reports[i].raw, s.reports[i].received, nil
		}
	}
	return nil, time.Time{}, store.ErrNotFound
}

func (s *Store) PruneReports(_ context.Context, cutoff time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	latest := map[string]int{}
	for i, r := range s.reports {
		latest[r.hostID] = i
	}
	var kept []rep
	var n int64
	for i, r := range s.reports {
		if r.received.Before(cutoff) && latest[r.hostID] != i {
			n++
			continue
		}
		kept = append(kept, r)
	}
	s.reports = kept
	return n, nil
}

func (s *Store) SaveAlert(_ context.Context, a store.Alert) (store.Alert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.ID == 0 {
		if _, ok := s.hosts[a.HostID]; !ok {
			return store.Alert{}, store.ErrNotFound
		}
		s.nextID++
		a.ID = s.nextID
		s.alerts = append(s.alerts, a)
		return a, nil
	}
	for i := range s.alerts {
		if s.alerts[i].ID == a.ID {
			s.alerts[i] = a
			return a, nil
		}
	}
	return store.Alert{}, store.ErrNotFound
}

func (s *Store) GetAlert(_ context.Context, id int64) (store.Alert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.alerts {
		if a.ID == id {
			return a, nil
		}
	}
	return store.Alert{}, store.ErrNotFound
}

func (s *Store) ListAlerts(_ context.Context, f store.AlertFilter) ([]store.Alert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.Alert
	for i := len(s.alerts) - 1; i >= 0; i-- {
		a := s.alerts[i]
		if f.HostID != "" && a.HostID != f.HostID {
			continue
		}
		if a.ClosedAt != nil && (f.OpenOnly || f.ClosedSince.IsZero() || a.ClosedAt.Before(f.ClosedSince)) {
			continue
		}
		out = append(out, a)
		if f.Limit > 0 && len(out) == f.Limit {
			break
		}
	}
	return out, nil
}

func (s *Store) GetKV(_ context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.kv[key]
	if !ok {
		return nil, store.ErrNotFound
	}
	return append([]byte(nil), v...), nil
}

func (s *Store) SetKV(_ context.Context, key string, value []byte, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kv[key] = append([]byte(nil), value...)
	return nil
}

func (s *Store) Backup(context.Context, string) error {
	return errors.New("memstore: backup not supported")
}

func (s *Store) Close() error { return nil }

// --- users ------------------------------------------------------------------

func (s *Store) userLocked(u store.User) store.User {
	u.Passkeys = 0
	for _, p := range s.passkeys {
		if p.UserID == u.ID {
			u.Passkeys++
		}
	}
	return u
}

func (s *Store) ListUsers(context.Context) ([]store.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]store.User, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, s.userLocked(u))
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

func (s *Store) GetUser(_ context.Context, id int64) (store.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[id]
	if !ok {
		return store.User{}, store.ErrNotFound
	}
	return s.userLocked(u), nil
}

func (s *Store) GetUserByHandle(_ context.Context, handle []byte) (store.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if bytes.Equal(u.Handle, handle) {
			return s.userLocked(u), nil
		}
	}
	return store.User{}, store.ErrNotFound
}

func (s *Store) CreateUser(_ context.Context, name string, handle []byte, now time.Time) (store.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if strings.EqualFold(u.Name, name) || bytes.Equal(u.Handle, handle) {
			return store.User{}, store.ErrConflict
		}
	}
	s.nextID++
	u := store.User{ID: s.nextID, Name: name, Handle: append([]byte(nil), handle...), CreatedAt: now}
	s.users[u.ID] = u
	return u, nil
}

func (s *Store) DeleteUser(_ context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[id]; !ok {
		return store.ErrNotFound
	}
	delete(s.users, id)
	keep := s.passkeys[:0]
	for _, p := range s.passkeys {
		if p.UserID != id {
			keep = append(keep, p)
		}
	}
	s.passkeys = keep
	for h, l := range s.links {
		if l.userID == id {
			delete(s.links, h)
		}
	}
	return nil
}

func (s *Store) ListPasskeys(_ context.Context, userID int64) ([]store.Passkey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.Passkey
	for _, p := range s.passkeys {
		if p.UserID == userID {
			out = append(out, p)
		}
	}
	return out, nil
}

func (s *Store) AddPasskey(_ context.Context, p store.Passkey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[p.UserID]; !ok {
		return store.ErrNotFound
	}
	for _, q := range s.passkeys {
		if q.ID == p.ID {
			return store.ErrConflict
		}
	}
	p.Data = append([]byte(nil), p.Data...)
	s.passkeys = append(s.passkeys, p)
	return nil
}

func (s *Store) UpdatePasskey(_ context.Context, id string, data []byte, used time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.passkeys {
		if s.passkeys[i].ID == id {
			s.passkeys[i].Data = append([]byte(nil), data...)
			s.passkeys[i].LastUsed = &used
		}
	}
	return nil
}

func (s *Store) DeletePasskey(_ context.Context, userID int64, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.passkeys {
		if p.ID == id && p.UserID == userID {
			s.passkeys = append(s.passkeys[:i], s.passkeys[i+1:]...)
			return nil
		}
	}
	return store.ErrNotFound
}

func (s *Store) CreateLoginLink(_ context.Context, hash []byte, userID, _ int64, expires, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[userID]; !ok {
		return store.ErrNotFound
	}
	s.links[string(hash)] = memLink{userID: userID, expires: expires}
	return nil
}

func (s *Store) PeekLoginLink(_ context.Context, hash []byte, now time.Time) (store.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.links[string(hash)]
	if !ok || !now.Before(l.expires) {
		return store.User{}, store.ErrNotFound
	}
	return s.userLocked(s.users[l.userID]), nil
}

func (s *Store) UseLoginLink(ctx context.Context, hash []byte, now time.Time) (store.User, error) {
	s.mu.Lock()
	l, ok := s.links[string(hash)]
	delete(s.links, string(hash))
	s.mu.Unlock()
	if !ok || !now.Before(l.expires) {
		return store.User{}, store.ErrNotFound
	}
	return s.GetUser(ctx, l.userID)
}
