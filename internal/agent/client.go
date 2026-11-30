package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/stamp/hafleet/internal/api"
	"github.com/stamp/hafleet/internal/auth"
	"github.com/stamp/hafleet/internal/report"
)

// ErrRevoked is returned when the server says this host is revoked.
var ErrRevoked = errors.New("host revoked on server")

// ErrUnauthorized is returned when the server rejects our identity or token.
var ErrUnauthorized = errors.New("unauthorized")

// Client talks to the hafleet server.
type Client struct {
	BaseURL string
	HTTP    *http.Client
	Now     func() time.Time
}

// NewClient returns a client with sane timeouts.
func NewClient(baseURL string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		HTTP:    &http.Client{Timeout: 30 * time.Second},
		Now:     time.Now,
	}
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, sign *State, hdr ...string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent())
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	if sign != nil {
		auth.Sign(req, sign.HostID, sign.secret, body, c.Now())
	}
	return c.HTTP.Do(req)
}

func checkStatus(resp *http.Response, want int) error {
	if resp.StatusCode == want {
		return nil
	}
	var e api.Error
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = json.Unmarshal(b, &e)
	msg := e.Error
	if msg == "" {
		msg = strings.TrimSpace(string(b))
	}
	switch resp.StatusCode {
	case http.StatusForbidden:
		return fmt.Errorf("%w: %s", ErrRevoked, msg)
	case http.StatusUnauthorized:
		return fmt.Errorf("%w: %s", ErrUnauthorized, msg)
	}
	return fmt.Errorf("server returned %d: %s", resp.StatusCode, msg)
}

// Enroll exchanges a one-time token for a host identity.
func (c *Client) Enroll(ctx context.Context, token, hostname, kind, version string) (*State, error) {
	body, _ := json.Marshal(api.EnrollRequest{Token: token, Hostname: hostname, Kind: kind, AgentVersion: version})
	resp, err := c.do(ctx, http.MethodPost, api.PathEnroll, body, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := checkStatus(resp, http.StatusCreated); err != nil {
		return nil, err
	}
	var er api.EnrollResponse
	if err := json.NewDecoder(resp.Body).Decode(&er); err != nil {
		return nil, fmt.Errorf("decode enroll response: %w", err)
	}
	st := &State{Server: c.BaseURL, HostID: er.HostID, Secret: er.Secret, RotatedAt: c.Now().UTC()}
	if err := st.decode(); err != nil {
		return nil, err
	}
	return st, nil
}

// Config fetches the agent configuration.
func (c *Client) Config(ctx context.Context, st *State) (api.AgentConfig, error) {
	var cfg api.AgentConfig
	resp, err := c.do(ctx, http.MethodGet, api.PathAgentConfig, nil, st)
	if err != nil {
		return cfg, err
	}
	defer resp.Body.Close()
	if err := checkStatus(resp, http.StatusOK); err != nil {
		return cfg, err
	}
	return cfg, json.NewDecoder(resp.Body).Decode(&cfg)
}

// Report sends a status report.
func (c *Client) Report(ctx context.Context, st *State, r *report.Report) error {
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	resp, err := c.do(ctx, http.MethodPost, api.PathReport, body, st)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return checkStatus(resp, http.StatusAccepted)
}

// SBOM uploads a gzip-compressed CycloneDX SBOM of the host.
func (c *Client) SBOM(ctx context.Context, st *State, gz []byte) error {
	hc := *c.HTTP
	hc.Timeout = 10 * time.Minute // large SBOMs on slow uplinks
	saved := c.HTTP
	c.HTTP = &hc
	defer func() { c.HTTP = saved }()
	resp, err := c.do(ctx, http.MethodPost, api.PathSBOM, gz, st, "Content-Encoding", "gzip")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return checkStatus(resp, http.StatusAccepted)
}

// Rotate asks for a new secret and returns the updated state. The caller
// must save it before using it.
func (c *Client) Rotate(ctx context.Context, st *State) (*State, error) {
	resp, err := c.do(ctx, http.MethodPost, api.PathRotate, []byte("{}"), st)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := checkStatus(resp, http.StatusOK); err != nil {
		return nil, err
	}
	var rr api.RotateResponse
	if err := json.NewDecoder(resp.Body).Decode(&rr); err != nil {
		return nil, err
	}
	next := &State{Server: st.Server, HostID: st.HostID, Secret: rr.Secret, RotatedAt: c.Now().UTC()}
	if err := next.decode(); err != nil {
		return nil, err
	}
	return next, nil
}
