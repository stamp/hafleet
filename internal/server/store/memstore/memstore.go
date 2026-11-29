// Package memstore is an in-memory store.Store for tests.
package memstore

import (
	"bytes"
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/stamp/hafleet/internal/server/store"
)

type token struct {
	hash    []byte
	siteID  int64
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
	mu      sync.Mutex
	nextID  int64
	sites   map[int64]store.Site
	tokens  []*token
	hosts   map[string]store.Host
	reports []rep
}

var _ store.Store = (*Store)(nil)

func New() *Store {
	return &Store{sites: map[int64]store.Site{}, hosts: map[string]store.Host{}}
}

func (s *Store) CreateSite(_ context.Context, name string, now time.Time) (store.Site, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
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

func (s *Store) CreateEnrollToken(_ context.Context, siteID int64, hash []byte, expires, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sites[siteID]; !ok {
		return store.ErrNotFound
	}
	s.tokens = append(s.tokens, &token{hash: hash, siteID: siteID, expires: expires})
	return nil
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

func (s *Store) Backup(context.Context, string) error {
	return errors.New("memstore: backup not supported")
}

func (s *Store) Close() error { return nil }
