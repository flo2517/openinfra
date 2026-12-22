package tenantsnapshot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// ErrRunLocked is returned when another backup or prune run holds the lock.
var ErrRunLocked = errors.New("tenantsnapshot: another run holds the lock")

// CatalogEntry is one snapshot in the catalog: its ID and its anchor, which holds
// identifiers and public values only. Keys stay in the vault.
type CatalogEntry struct {
	SnapshotID string          `json:"snapshot_id"`
	Created    int64           `json:"created_unix"`
	Anchor     json.RawMessage `json:"anchor"`
}

// Backend is what a run calls. The tenantctl command supplies real ones; the
// tests supply fakes.
type Backend struct {
	// Backup creates one snapshot and returns its ID and anchor (JSON).
	Backup func(ctx context.Context) (id string, anchor json.RawMessage, err error)
	// Verify checks a snapshot against its anchor without writing plaintext.
	Verify func(ctx context.Context, anchor json.RawMessage) error
	// Forget destroys the snapshot's key and removes its objects.
	Forget func(ctx context.Context, anchor json.RawMessage) (ErasureReport, error)
}

// LoadCatalog reads the catalog. A missing file is an empty catalog.
func LoadCatalog(path string) ([]CatalogEntry, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var entries []CatalogEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, fmt.Errorf("tenantsnapshot: catalog: %w", err)
	}
	return entries, nil
}

// SaveCatalog writes the catalog atomically: temp file, sync, rename, sync of
// the directory. A crash leaves the old catalog or the new one, never a mix.
func SaveCatalog(path string, entries []CatalogEntry) error {
	b, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	return createOrReplaceDurable(path, append(b, '\n'))
}

func createOrReplaceDurable(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// Lock is an exclusive run lock on a file. A second Acquire fails at once.
type Lock struct {
	f *os.File
}

// AcquireLock takes the lock file at path, creating it if needed.
func AcquireLock(path string) (*Lock, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrRunLocked
		}
		return nil, err
	}
	return &Lock{f: f}, nil
}

// Release drops the lock.
func (l *Lock) Release() error {
	err := syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	if cerr := l.f.Close(); err == nil {
		err = cerr
	}
	return err
}

// Selection is what pruning would do: the entries kept and the entries removed.
// Unverified entries are never removed automatically: a failure may be
// temporary (storage nodes down), and destroying a key loses a backup for good.
// They are reported, and removed only when named in DestroyUnverified.
type Selection struct {
	Keep       []CatalogEntry
	Remove     []CatalogEntry
	Unverified []string
	// Reason is set when nothing is pruned, for example when fewer than keepLast
	// snapshots verify.
	Reason string
}

// Select keeps the newest keepLast entries that verify. Older verified entries
// are removed. An entry that does not verify is never removed unless its ID is
// in destroy. Nothing is removed when fewer than keepLast entries verify. The
// catalog is append-only, so its order is creation order and the newest entry
// is the last one (the timestamp can tie within a second).
func Select(ctx context.Context, entries []CatalogEntry, keepLast int, verify func(context.Context, json.RawMessage) error, destroy map[string]bool) (Selection, error) {
	if keepLast < 1 {
		return Selection{}, errors.New("tenantsnapshot: keep-last must be at least 1")
	}
	var sel Selection
	verified := 0
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if verify(ctx, e.Anchor) != nil {
			sel.Unverified = append(sel.Unverified, e.SnapshotID)
			if destroy[e.SnapshotID] {
				sel.Remove = append(sel.Remove, e)
			}
			continue
		}
		if verified < keepLast {
			verified++
			sel.Keep = append(sel.Keep, e)
			continue
		}
		sel.Remove = append(sel.Remove, e)
	}
	if verified < keepLast {
		return Selection{Keep: sel.Keep, Reason: fmt.Sprintf("only %d snapshots verify; keeping %d means nothing is pruned", verified, keepLast)}, nil
	}
	return sel, nil
}

// applySelection applies a selection: each removed entry is forgotten, then dropped from
// the catalog and the catalog is saved, so a crash in the middle loses no entry
// that still has a key. Entries that verify are not touched by the selection.
func applySelection(ctx context.Context, catalogPath string, entries []CatalogEntry, sel Selection, b Backend) ([]CatalogEntry, error) {
	current := append([]CatalogEntry(nil), entries...)
	for _, e := range sel.Remove {
		if _, err := b.Forget(ctx, e.Anchor); err != nil {
			return current, fmt.Errorf("tenantsnapshot: forget %s: %w", e.SnapshotID, err)
		}
		current = drop(current, e.SnapshotID)
		if err := SaveCatalog(catalogPath, current); err != nil {
			return current, err
		}
	}
	return current, nil
}

func drop(entries []CatalogEntry, id string) []CatalogEntry {
	out := entries[:0:0]
	for _, e := range entries {
		if e.SnapshotID != id {
			out = append(out, e)
		}
	}
	return out
}

// RunResult says what a run did.
type RunResult struct {
	Created    string
	Kept       int
	Pruned     []string
	Unverified []string // reported, never removed unless named
	NoPrune    string
	DryRun     bool
}

// Options control one run.
type Options struct {
	CatalogPath string
	LockPath    string
	KeepLast    int  // 0 means no pruning
	Apply       bool // destroy keys (prune only)
	// DestroyUnverified names unverified snapshots whose keys may be destroyed.
	// Nothing else is destroyed for failing verification.
	DestroyUnverified []string
	// Hook is called at named stages; a non-nil error stops the run there. The
	// tests use it to simulate a crash.
	Hook func(stage string) error
}

// Run backs up once, verifies the new snapshot, and then prunes when KeepLast
// is set. Pruning never runs if the backup or its verification failed.
func Run(ctx context.Context, o Options, b Backend) (RunResult, error) {
	lock, err := AcquireLock(o.LockPath)
	if err != nil {
		return RunResult{}, err
	}
	defer lock.Release()

	entries, err := LoadCatalog(o.CatalogPath)
	if err != nil {
		return RunResult{}, err
	}
	id, anchor, err := b.Backup(ctx)
	if err != nil {
		return RunResult{}, fmt.Errorf("tenantsnapshot: backup failed, nothing pruned: %w", err)
	}
	if err := b.Verify(ctx, anchor); err != nil {
		return RunResult{}, fmt.Errorf("tenantsnapshot: new backup does not verify, nothing pruned: %w", err)
	}
	entries = append(entries, CatalogEntry{SnapshotID: id, Created: time.Now().Unix(), Anchor: anchor})
	if err := SaveCatalog(o.CatalogPath, entries); err != nil {
		return RunResult{}, err
	}
	res := RunResult{Created: id}
	if err := stage(o.Hook, "after-backup"); err != nil {
		return res, err
	}
	if o.KeepLast == 0 {
		return res, nil
	}
	return prunePlan(ctx, o, entries, b, res)
}

// PruneRun runs the pruning step alone (the snapshot prune command). Without Apply
// it only reports what it would remove.
func PruneRun(ctx context.Context, o Options, b Backend) (RunResult, error) {
	lock, err := AcquireLock(o.LockPath)
	if err != nil {
		return RunResult{}, err
	}
	defer lock.Release()
	entries, err := LoadCatalog(o.CatalogPath)
	if err != nil {
		return RunResult{}, err
	}
	return prunePlan(ctx, o, entries, b, RunResult{})
}

func prunePlan(ctx context.Context, o Options, entries []CatalogEntry, b Backend, res RunResult) (RunResult, error) {
	destroy := map[string]bool{}
	for _, id := range o.DestroyUnverified {
		destroy[id] = true
	}
	sel, err := Select(ctx, entries, o.KeepLast, b.Verify, destroy)
	if err != nil {
		return res, err
	}
	if err := stage(o.Hook, "before-prune"); err != nil {
		return res, err
	}
	res.Unverified = sel.Unverified
	if sel.Reason != "" {
		res.NoPrune = sel.Reason
		res.Kept = len(sel.Keep)
		return res, nil
	}
	res.Kept = len(sel.Keep)
	if !o.Apply {
		res.DryRun = true
		for _, e := range sel.Remove {
			res.Pruned = append(res.Pruned, e.SnapshotID)
		}
		return res, nil
	}
	if _, err := applySelection(ctx, o.CatalogPath, entries, sel, b); err != nil {
		return res, err
	}
	for _, e := range sel.Remove {
		res.Pruned = append(res.Pruned, e.SnapshotID)
	}
	return res, nil
}

func stage(h func(string) error, name string) error {
	if h == nil {
		return nil
	}
	return h(name)
}
