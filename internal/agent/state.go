// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

const stateFile = "state.json"

// State is what an enrolled agent keeps on disk, readable only by its user.
type State struct {
	ControllerURL string             `json:"controller_url"`
	ProbeID       string             `json:"probe_id"`
	PrivateKey    ed25519.PrivateKey `json:"private_key"`
	ControllerKey ed25519.PublicKey  `json:"controller_key"`
}

// LoadState reads the state from dir. It returns an error wrapping
// os.ErrNotExist when the agent has not enrolled yet.
func LoadState(dir string) (*State, error) {
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	if s.ProbeID == "" || len(s.PrivateKey) != ed25519.PrivateKeySize || len(s.ControllerKey) != ed25519.PublicKeySize {
		return nil, errors.New("state file is incomplete")
	}
	return &s, nil
}

// Save writes the state atomically with mode 0600.
func (s *State) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, stateFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, stateFile))
}
