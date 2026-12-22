package queuenode

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// heightFileName is the persisted floor, under the replay directory.
const heightFileName = "finalized-height"

// heightFloor is the highest finalized height this node has seen, kept across
// restarts (QR3). A chain read that answers lower, from a lagging or lying
// replica, does not lower it: the Append deadline gate and the held-entry
// answer both use the floor, so a node cannot be walked back into accepting
// an entry it already treated as past its deadline.
type heightFloor struct {
	mu   sync.Mutex
	path string
	max  uint64
}

// openHeightFloor loads the floor from dir. A missing file means zero; an
// unreadable or malformed file is an error, and the node does not start.
func openHeightFloor(dir string) (*heightFloor, error) {
	f := &heightFloor{path: filepath.Join(dir, heightFileName)}
	raw, err := os.ReadFile(f.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return f, nil
	case err != nil:
		return nil, err
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("height floor %s is malformed: %w", f.path, err)
	}
	f.max = v
	return f, nil
}

// observe raises the floor to h, persists it, and returns the floor. A lower
// h leaves the floor where it is. A failed write is an error: the caller
// refuses rather than act on an unpersisted height.
func (f *heightFloor) observe(h uint64) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if h <= f.max {
		return f.max, nil
	}
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.FormatUint(h, 10)+"\n"), 0o600); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, f.path); err != nil {
		return 0, err
	}
	f.max = h
	return h, nil
}
