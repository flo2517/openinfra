package tenantobjects

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

// The index is the tenant's only record of its objects (ADR-068 §5).
const indexVersion = 1

type entry struct {
	ObjectID   []byte `json:"object_id"`
	BlobID     []byte `json:"blob_id"`
	WrappedKey []byte `json:"wrapped_key"`
	// Size is the plaintext size, which no node learns.
	Size uint64 `json:"size"`
	// Holders are the nodes that confirmed the blob, as <account>@<host:port>.
	Holders []string `json:"holders"`
	// Modified is when the object was put, in Unix seconds; 0 if unknown.
	Modified int64 `json:"modified,omitempty"`
}

type index struct {
	Version int              `json:"version"`
	Objects map[string]entry `json:"objects"`
	// Leftovers are blobs some node may hold that no object names: what an
	// interrupted put or an unconfirmed deletion leaves. Without them the
	// tenant could not name those blobs again, and they would count against its
	// quota for good.
	Leftovers []leftover `json:"leftovers,omitempty"`
}

type leftover struct {
	BlobID []byte   `json:"blob_id"`
	Nodes  []string `json:"nodes"`
}

// setLeftover records that nodes may still hold blob; with no node, it forgets
// the blob.
func (i *index) setLeftover(blob []byte, nodes []string) {
	i.Leftovers = slices.DeleteFunc(i.Leftovers, func(l leftover) bool { return bytes.Equal(l.BlobID, blob) })
	if len(nodes) > 0 {
		i.Leftovers = append(i.Leftovers, leftover{BlobID: slices.Clone(blob), Nodes: slices.Clone(nodes)})
	}
}

// ErrLocked means another process holds the index, or one died holding it.
var ErrLocked = errors.New("tenantobjects: the index is in use")

// lockIndex takes the index's lock file. Two writers at once could each drop
// the other's entry, and a dropped entry is a lost object.
func lockIndex(path string) (unlock func(), err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("tenantobjects: create the index directory: %w", err)
	}
	lock := path + ".lock"
	file, err := os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("%w: %s exists. If no other command is running, delete it", ErrLocked, lock)
	}
	if err != nil {
		return nil, fmt.Errorf("tenantobjects: lock the index: %w", err)
	}
	_ = file.Close()
	return func() { _ = os.Remove(lock) }, nil
}

// loadIndex reads the index; a missing file is an empty one.
func loadIndex(path string) (index, error) {
	loaded := index{Version: indexVersion, Objects: map[string]entry{}}
	blob, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return loaded, nil
	}
	if err != nil {
		return loaded, fmt.Errorf("tenantobjects: read the index: %w", err)
	}
	if err := json.Unmarshal(blob, &loaded); err != nil {
		return loaded, fmt.Errorf("tenantobjects: the index %s is damaged: %w", path, err)
	}
	if loaded.Version != indexVersion {
		return loaded, fmt.Errorf("tenantobjects: the index %s has version %d, this client reads %d",
			path, loaded.Version, indexVersion)
	}
	if loaded.Objects == nil {
		loaded.Objects = map[string]entry{}
	}
	return loaded, nil
}

// save replaces the index at path in one step, so that a crash leaves the old
// index or the new one.
func (i index) save(path string) error {
	blob, err := json.MarshalIndent(i, "", "  ")
	if err != nil {
		return fmt.Errorf("tenantobjects: encode the index: %w", err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".index-*")
	if err != nil {
		return fmt.Errorf("tenantobjects: write the index: %w", err)
	}
	defer func() { _ = os.Remove(temporary.Name()) }()
	_, err = temporary.Write(blob)
	if err == nil {
		err = temporary.Sync()
	}
	if closeErr := temporary.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(temporary.Name(), path)
	}
	if err == nil {
		err = syncDirectory(filepath.Dir(path))
	}
	if err != nil {
		return fmt.Errorf("tenantobjects: write the index: %w", err)
	}
	return nil
}

// syncDirectory makes a rename in directory survive a crash.
func syncDirectory(directory string) error {
	handle, err := os.Open(directory)
	if err != nil {
		return err
	}
	err = handle.Sync()
	if closeErr := handle.Close(); err == nil {
		err = closeErr
	}
	return err
}
