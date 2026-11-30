package agent

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// State is the agent identity, stored on disk after enrollment.
type State struct {
	Server string `json:"server"`
	HostID string `json:"host_id"`
	Secret string `json:"secret"` // base64url, as issued by the server
	// RotatedAt is when the secret was issued (enrollment or rotation).
	RotatedAt time.Time `json:"rotated_at,omitzero"`

	secret []byte
}

func (s *State) decode() error {
	b, err := base64.RawURLEncoding.DecodeString(s.Secret)
	if err != nil || len(b) == 0 || s.HostID == "" {
		return errors.New("state: invalid host id or secret")
	}
	s.secret = b
	return nil
}

const stateFile = "state.json"

// LoadState reads the state from dir. It returns (nil, nil) when the
// agent has not enrolled yet.
func LoadState(dir string) (*State, error) {
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	if err := s.decode(); err != nil {
		return nil, err
	}
	return &s, nil
}

// Save writes the state atomically with mode 0600.
func (s *State) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// The state file holds the agent secret by design; it is written 0600.
	b, err := json.MarshalIndent(s, "", "  ") //nolint:gosec // G117: intended
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, stateFile+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, stateFile))
}
