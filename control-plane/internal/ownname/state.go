package ownname

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// The route state of each name survives a restart (DN22). It holds the routed
// declaration, the first agreed absence (the grace clock) and the last agreement. The
// table itself is not persisted: after a restart it serves nothing until the checks
// run again, and each name then decides from the state saved here, so a restart
// neither restarts the grace nor lets a second record win.

// ErrStateFile is returned for a state file that is not in its one format.
var ErrStateFile = errors.New("ownname: the route state file is not readable")

// SaveStates writes the route state of every name, atomically: a temporary file in the
// same folder, synced, then renamed over the old file.
func SaveStates(path string, states map[string]NameState) error {
	b, err := json.Marshal(states)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ownname-state-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// LoadStates reads the route state saved by SaveStates. A missing file is an empty state.
func LoadStates(path string) (map[string]NameState, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]NameState{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStateFile, err)
	}
	states := map[string]NameState{}
	if err := json.Unmarshal(b, &states); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStateFile, err)
	}
	return states, nil
}
