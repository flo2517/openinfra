package tenantobjects

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/openinfra/network/internal/tenantsecrets"
)

// The index is the tenant's only record of its objects (ADR-068 §5) until the
// bucket is published (ADR-074). An index that publishes carries the next
// version, so that a client that does not know of publications refuses it
// instead of dropping what it does not read.
const (
	indexVersion          = 1
	publishedIndexVersion = 2
	// An index that holds the date of an address carries the next one, so that
	// a client that does not know of records refuses it.
	datedIndexVersion = 3
	// An index with an object that has a ciphertext per holder carries the next
	// one.
	copiesIndexVersion = 4
)

type entry struct {
	ObjectID   []byte `json:"object_id"`
	BlobID     []byte `json:"blob_id"`
	WrappedKey []byte `json:"wrapped_key"`
	// Size is the plaintext size, which no node learns.
	Size uint64 `json:"size"`
	// Holders are the nodes that confirmed the blob, as <account>@<host:port>.
	Holders []string `json:"holders"`
	// Copies, when set, is what each holder has, in the order of Holders;
	// BlobID is then empty (ADR-080 §1).
	Copies []copyRef `json:"copies,omitempty"`
	// Modified is when the object was put, in Unix seconds; 0 if unknown.
	Modified int64 `json:"modified,omitempty"`
	// Tag authenticates the entry under the secrets root; see entryMessage.
	Tag []byte `json:"tag,omitempty"`
}

// entryMessage is what an entry's tag covers: everything that says what the
// object is, under the name it has. Holders are left out: they only say where
// to ask, and whatever a node answers is checked against the blob id. The
// index as a whole has its own tag, which covers them.
func entryMessage(name string, e entry) []byte {
	message := []byte("openinfra-object-index-entry-v1\x00")
	for _, field := range [][]byte{[]byte(name), e.ObjectID, e.BlobID, e.WrappedKey} {
		message = binary.BigEndian.AppendUint32(message, uint32(len(field))) //nolint:gosec // bounded by the index file
		message = append(message, field...)
	}
	message = binary.BigEndian.AppendUint64(message, e.Size)
	message = binary.BigEndian.AppendUint64(message, uint64(e.Modified)) //nolint:gosec // a bit pattern, not a value
	// Only an entry with copies goes on: the tags of the others do not change.
	if len(e.Copies) == 0 {
		return message
	}
	message = binary.BigEndian.AppendUint32(message, uint32(len(e.Copies))) //nolint:gosec // bounded by the index file
	for _, c := range e.Copies {
		for _, field := range [][]byte{c.ID, c.BlobID} {
			message = binary.BigEndian.AppendUint32(message, uint32(len(field))) //nolint:gosec // bounded by the index file
			message = append(message, field...)
		}
	}
	return message
}

func tagEntry(root *tenantsecrets.Root, name string, e *entry) error {
	tag, err := root.ObjectIndexTag(entryMessage(name, *e))
	if err != nil {
		return err
	}
	e.Tag = tag
	return nil
}

// checkEntry verifies an entry's tag when the root is at hand.
func checkEntry(root *tenantsecrets.Root, name string, e entry) error {
	if root == nil {
		return nil
	}
	if len(e.Tag) == 0 {
		return fmt.Errorf("%w: %q has no tag; if an earlier version wrote this index, run `tenantctl object seal` once", ErrIndexEntry, name)
	}
	want, err := root.ObjectIndexTag(entryMessage(name, e))
	if err != nil {
		return err
	}
	if !hmac.Equal(e.Tag, want) {
		return fmt.Errorf("%w: %q was changed or written under another secrets root", ErrIndexEntry, name)
	}
	return nil
}

var (
	// ErrIndex refuses an index the secrets root did not write.
	ErrIndex = errors.New("tenantobjects: the index is not authentic")
	// ErrIndexEntry refuses one of its entries; it is an ErrIndex.
	ErrIndexEntry = fmt.Errorf("%w: an entry", ErrIndex)
)

// indexMessage is what the tag of a whole index covers: all of it, so that no
// entry, holder or leftover blob can be added, changed or dropped, and the name
// of its file, which is the bucket's, so that one bucket's index does not pass
// for another's. An older copy of the same index still passes: nothing outside
// the file says which is the latest.
func indexMessage(path string, i index) ([]byte, error) {
	i.Tag = nil
	body, err := json.Marshal(i)
	if err != nil {
		return nil, fmt.Errorf("tenantobjects: encode the index: %w", err)
	}
	name := filepath.Base(path)
	message := []byte("openinfra-object-index-v1\x00")
	message = binary.BigEndian.AppendUint32(message, uint32(len(name))) //nolint:gosec // a file name
	return append(append(message, name...), body...), nil
}

// namesNothing reports an index with nothing to read, ask for or delete.
func (i index) namesNothing() bool {
	return len(i.Objects) == 0 && len(i.Leftovers) == 0 && len(i.Superseded) == 0 && i.Bucket == nil
}

// checkIndex verifies the tag of a whole index when the root is at hand.
func checkIndex(root *tenantsecrets.Root, path string, i index) error {
	if root == nil || (len(i.Tag) == 0 && i.namesNothing()) {
		return nil
	}
	if len(i.Tag) == 0 {
		return fmt.Errorf("%w: %s has no tag. If an earlier version of tenantctl wrote it, `tenantctl object seal` "+
			"lists what it names before authenticating it; otherwise do not use it", ErrIndex, path)
	}
	message, err := indexMessage(path, i)
	if err != nil {
		return err
	}
	want, err := root.ObjectIndexTag(message)
	if err != nil {
		return err
	}
	if !hmac.Equal(i.Tag, want) {
		return fmt.Errorf("%w: %s was changed, was written under another secrets root, or is not under its own file name",
			ErrIndex, path)
	}
	return nil
}

type index struct {
	Version int              `json:"version"`
	Objects map[string]entry `json:"objects"`
	// Leftovers are blobs some node may hold that no object names: what an
	// interrupted put or an unconfirmed deletion leaves. Without them the
	// tenant could not name those blobs again, and they would count against its
	// quota for good.
	Leftovers []leftover `json:"leftovers,omitempty"`
	// Bucket is set once the index has been published (ADR-074).
	Bucket     *publishedBucket `json:"bucket,omitempty"`
	Superseded []supersededBlob `json:"superseded,omitempty"`
	// RecordDates is, for each holder address taken from a storage record
	// (ADR-068 Amendment 3), when that record was signed: no record that is not
	// newer replaces it.
	RecordDates map[string]uint64 `json:"record_dates,omitempty"`
	// Sequence counts the writes of this index.
	Sequence uint64 `json:"sequence,omitempty"`
	// Tag authenticates the whole index; see indexMessage.
	Tag []byte `json:"tag,omitempty"`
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

func (i *index) hasLeftover(blob []byte) bool {
	return slices.ContainsFunc(i.Leftovers, func(l leftover) bool { return bytes.Equal(l.BlobID, blob) })
}

var errNoIndex = errors.New("tenantobjects: an index path is required")

// ErrLocked means another process holds the index, or one died holding it.
var ErrLocked = errors.New("tenantobjects: the index is in use")

// lockIndex takes the index's lock file. Two writers at once could each drop
// the other's entry, and a dropped entry is a lost object.
func lockIndex(path string) (unlock func(), err error) {
	if path == "" {
		return nil, errNoIndex
	}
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

// waitForIndex is lockIndex that waits up to limit while another holds it.
func waitForIndex(ctx context.Context, path string, limit time.Duration) (unlock func(), err error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for {
		unlock, err = lockIndex(path)
		if !errors.Is(err, ErrLocked) {
			return unlock, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// loadIndex reads the index; a missing file is an empty one.
func loadIndex(path string) (index, error) {
	loaded := index{Version: indexVersion, Objects: map[string]entry{}}
	if path == "" {
		return loaded, errNoIndex
	}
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
	if loaded.Version < indexVersion || loaded.Version > copiesIndexVersion {
		return loaded, fmt.Errorf("tenantobjects: the index %s has version %d, this client reads %d",
			path, loaded.Version, copiesIndexVersion)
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

// dropUnusedDates forgets the dates of addresses the index no longer names.
func (i *index) dropUnusedDates() {
	if len(i.RecordDates) == 0 {
		return
	}
	used := map[string]bool{}
	mark := func(holders []string) {
		for _, holder := range holders {
			used[holder] = true
		}
	}
	for _, e := range i.Objects {
		mark(e.Holders)
	}
	for _, l := range i.Leftovers {
		mark(l.Nodes)
	}
	for _, old := range i.Superseded {
		mark(old.Nodes)
	}
	if i.Bucket != nil && i.Bucket.Manifest != nil {
		mark(i.Bucket.Manifest.Nodes)
	}
	maps.DeleteFunc(i.RecordDates, func(holder string, _ uint64) bool { return !used[holder] })
}
