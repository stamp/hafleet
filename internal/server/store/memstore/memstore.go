// Package memstore is an in-memory store.Store for tests.
package memstore

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/stamp/hafleet/internal/server/store"
)

type token struct {
	hash    []byte
	siteID  int64
	created time.Time
	expires time.Time
	used    bool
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
	sites    map[int64]store.Site
	tokens   []*token
	hosts    map[string]store.Host
	reports  []rep
	settings map[int64][]byte
	alerts   []store.Alert
	kv       map[string][]byte
}

var _ store.Store = (*Store)(nil)

func New() *Store {
	return &Store{sites: map[int64]store.Site{}, hosts: map[string]store.Host{}, settings: map[int64][]byte{}, kv: map[string][]byte{}}
}

func (s *Store) CreateSite(_ context.Context, name string, now time.Time) (store.Site, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.sites {
		if o.Name == name {
			return store.Site{}, store.ErrConflict
		}
	}
	s.nextID++
	site := store.Site{ID: s.nextID, Name: name, CreatedAt: now}
	s.sites[site.ID] = site
	return site, nil
}

func (s *Store) ListSites(context.Context) ([]store.Site, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]store.Site, 0, len(s.sites))
	for _, v := range s.sites {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Store) CreateEnrollToken(_ context.Context, siteID int64, hash []byte, expires, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sites[siteID]; !ok {
		return store.ErrNotFound
	}
	s.tokens = append(s.tokens, &token{hash: hash, siteID: siteID, created: now, expires: expires})
	return nil
}

func (s *Store) RenameSite(_ context.Context, id int64, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	site, ok := s.sites[id]
	if !ok {
		return store.ErrNotFound
	}
	for _, o := range s.sites {
		if o.ID != id && o.Name == name {
			return store.ErrConflict
		}
	}
	site.Name = name
	s.sites[id] = site
	return nil
}

func (s *Store) ListEnrollTokens(_ context.Context, siteID int64, now time.Time) ([]store.EnrollToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.EnrollToken
	for _, t := range s.tokens {
		if t.siteID == siteID && !t.used && now.Before(t.expires) {
			out = append(out, store.EnrollToken{ID: hex.EncodeToString(t.hash), SiteID: siteID, CreatedAt: t.created, ExpiresAt: t.expires})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) DeleteEnrollToken(_ context.Context, siteID int64, hash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, t := range s.tokens {
		if t.siteID == siteID && !t.used && bytes.Equal(t.hash, hash) {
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
			if t.used || !now.Before(t.expires) {
				return store.Host{}, store.ErrTokenInvalid
			}
			t.used = true
			h.SiteID = t.siteID
			h.CreatedAt = now
			s.hosts[h.ID] = h
			return h, nil
		}
	}
	return store.Host{}, store.ErrTokenInvalid
}

func (s *Store) GetHost(_ context.Context, id string) (store.Host, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.hosts[id]
	if !ok {
		return store.Host{}, store.ErrNotFound
	}
	return h, nil
}

func (s *Store) ListHosts(context.Context) ([]store.HostSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]store.HostSummary, 0, len(s.hosts))
	for _, h := range s.hosts {
		out = append(out, store.HostSummary{Host: h, SiteName: s.sites[h.SiteID].Name})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SiteName != out[j].SiteName {
			return out[i].SiteName < out[j].SiteName
		}
		return out[i].Hostname < out[j].Hostname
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

func (s *Store) SiteSettings(_ context.Context, siteID int64) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sites[siteID]; !ok {
		return nil, store.ErrNotFound
	}
	return append([]byte(nil), s.settings[siteID]...), nil
}

func (s *Store) SetSiteSettings(_ context.Context, siteID int64, b []byte, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sites[siteID]; !ok {
		return store.ErrNotFound
	}
	s.settings[siteID] = append([]byte(nil), b...)
	return nil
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
