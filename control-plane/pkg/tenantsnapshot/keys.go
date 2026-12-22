package tenantsnapshot

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/openinfra/network/internal/tenantsecrets"
)

// ErrKeyErased is returned when a snapshot's DEK wrapper is gone. The snapshot's
// ciphertext may still sit at storage nodes; without the DEK it cannot be read.
var ErrKeyErased = errors.New("tenantsnapshot: the snapshot key was erased")

// ErrKeyPermissions is returned when a wrapper file is readable or writable by
// group or others. The vault refuses it rather than trust a file another user
// could have changed.
var ErrKeyPermissions = errors.New("tenantsnapshot: the key file is readable or writable by others")

// KeyVault keeps each snapshot's DEK wrapped under the tenant's root (ADR-051 §2
// style, through tenantsecrets). The DEK is never stored in the clear. Deleting
// the wrapper is the erasure (ADR-057 §4.2): the wrapper is the only stored copy.
type KeyVault struct {
	dir  string
	root *tenantsecrets.Root
}

// OpenKeyVault opens or creates the vault directory (mode 0700).
func OpenKeyVault(dir string, root *tenantsecrets.Root) (*KeyVault, error) {
	if root == nil {
		return nil, errors.New("tenantsnapshot: a vault needs the tenant root")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	v := &KeyVault{dir: dir, root: root}
	unlock, err := v.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	// Under the lock: a temp wrapper is only stale when no Save is in flight. The
	// leftovers of an interrupted Save hold wrappers, so they are destroyed.
	stale, err := filepath.Glob(filepath.Join(dir, "*.dek.tmp"))
	if err != nil && !errors.Is(err, filepath.ErrBadPattern) {
		return nil, err
	}
	for _, p := range stale {
		if err := overwriteAndRemove(p); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// lock takes the vault's exclusive lock, held for the whole of a Save, an Erase
// and the stale cleanup. It is an flock, so a process that dies holding it does
// not block later callers. Two handles or processes on one vault cannot remove
// each other's temp wrapper (review U5).
func (v *KeyVault) lock() (func(), error) {
	f, err := os.OpenFile(filepath.Join(v.dir, ".vault.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func (v *KeyVault) path(id [32]byte) string {
	return filepath.Join(v.dir, hex.EncodeToString(id[:])+".dek")
}

// vaultWrapDomain is the HPKE info domain of a vault wrapper. It is the
// snapshot's own label, not the secrets' label, so a secret wrapper and a
// snapshot wrapper can never be opened in place of each other.
const vaultWrapDomain = "openinfra-snapshot-vault-wrap-v1\x00"

// wrapInfoVersion is the version the snapshot wrap binds, alongside the snapshot
// ID, so a wrapper cannot be moved to another snapshot.
const wrapInfoVersion = 0

// ErrKeyExists is returned by Save when the snapshot ID already has a wrapper.
// A snapshot ID is used for one pass only.
var ErrKeyExists = errors.New("tenantsnapshot: the snapshot ID already has a key")

func vaultWrapInfo(id [32]byte) []byte {
	out := make([]byte, 0, len(vaultWrapDomain)+40)
	out = append(out, vaultWrapDomain...)
	out = append(out, id[:]...)
	var v [8]byte
	binary.LittleEndian.PutUint64(v[:], wrapInfoVersion)
	return append(out, v[:]...)
}

// Save wraps the DEK and creates its wrapper, refusing an ID that already has
// one. Before it returns, it reads the wrapper back and opens it: a Save that
// reports success always leaves a key that loads, so Create never uploads under a
// key it cannot load. A wrapper that does not open is removed and the call fails.
// Call Save before the upload, so the key exists before any ciphertext does.
func (v *KeyVault) Save(id [32]byte, dek [32]byte) error {
	wrapped, err := v.root.WrapBytes(vaultWrapInfo(id), dek[:])
	if err != nil {
		return err
	}
	unlock, err := v.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if err := createDurable(v.path(id), wrapped); err != nil {
		return err
	}
	got, err := v.Load(id)
	if err != nil || got != dek {
		removeErr := overwriteAndRemove(v.path(id))
		if err == nil {
			err = errors.New("tenantsnapshot: the wrapper does not hold the key that was saved")
		}
		return errors.Join(fmt.Errorf("tenantsnapshot: read-back after save: %w", err), removeErr)
	}
	return nil
}

// Load unwraps the DEK. It returns ErrKeyErased when the wrapper is gone.
func (v *KeyVault) Load(id [32]byte) ([32]byte, error) {
	st, err := os.Stat(v.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return [32]byte{}, ErrKeyErased
	}
	if err != nil {
		return [32]byte{}, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return [32]byte{}, ErrKeyPermissions
	}
	b, err := os.ReadFile(v.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return [32]byte{}, ErrKeyErased
	}
	if err != nil {
		return [32]byte{}, err
	}
	plain, err := v.root.UnwrapBytes(vaultWrapInfo(id), b)
	if err != nil {
		return [32]byte{}, fmt.Errorf("tenantsnapshot: wrapper does not open for this snapshot: %w", err)
	}
	defer clear(plain)
	if len(plain) != 32 {
		return [32]byte{}, fmt.Errorf("tenantsnapshot: wrapper holds %d bytes, want 32", len(plain))
	}
	var dek [32]byte
	copy(dek[:], plain)
	return dek, nil
}

// Erase destroys the wrapper: the file is overwritten with random bytes, synced
// and removed. This is best effort: on copy-on-write or journaling file systems
// the old blocks may survive the overwrite, so erasure rests on the wrapper no
// longer being openable by anything that holds the root, and on the backup
// rules in ADR-057 §4.2. Erasing an absent wrapper succeeds, so the call can be repeated.
func (v *KeyVault) Erase(id [32]byte) error {
	unlock, err := v.lock()
	if err != nil {
		return err
	}
	defer unlock()
	// A crash between the temp file's sync and its rename can leave a copy of the
	// wrapper under the temp name, so both names are destroyed.
	for _, p := range []string{v.path(id), v.path(id) + ".tmp"} {
		if err := overwriteAndRemove(p); err != nil {
			return err
		}
	}
	return syncDir(v.dir)
}

// overwriteAndRemove replaces the file's bytes with random bytes, syncs, and
// removes it. An absent file is success.
func overwriteAndRemove(p string) error {
	st, err := os.Stat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	noise := make([]byte, st.Size())
	if _, err := rand.Read(noise); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if _, err := f.Write(noise); err != nil {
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
	return os.Remove(p)
}

// createDurable creates path with b, mode 0600, and fails if path exists. The
// bytes go through a temp file that is synced, then hard-linked into place, which
// fails if path appeared meanwhile. A temp file left after a failed link holds
// the same wrapper, so it is overwritten and removed, not just unlinked.
func createDurable(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return errors.Join(err, overwriteAndRemove(tmp))
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return errors.Join(err, overwriteAndRemove(tmp))
	}
	if err := f.Close(); err != nil {
		return errors.Join(err, overwriteAndRemove(tmp))
	}
	if err := os.Link(tmp, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			err = ErrKeyExists
		}
		if rmErr := overwriteAndRemove(tmp); rmErr != nil {
			return errors.Join(err, rmErr)
		}
		return err
	}
	if err := os.Remove(tmp); err != nil { // same inode as path: unlink only
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// ErasureNotice is what the tenant is told about erasure. It promises only what
// this code does: the key wrapper it holds is destroyed. It does not promise that
// copies elsewhere are gone.
const ErasureNotice = "Erasing a snapshot destroys the key this client holds for it, so the snapshot cannot be read from this client. " +
	"The ciphertext may remain at storage nodes, and copies of the key wrapper in backups, or the provider's copy of the sealed key, " +
	"cannot be deleted or confirmed as deleted by this client. The report lists what could not be confirmed."

// NotConfirmed lists the places a copy of the wrapped DEK or the ciphertext may
// remain, which this client cannot reach or confirm. The report carries them.
var NotConfirmed = []string{
	"the vault's own medium: an in-place overwrite is not guaranteed to reach every physical copy on SSDs, copy-on-write or journaling file systems, so an old copy of a wrapper can survive erasure",
	"while the tenant root exists, any surviving wrapper still opens: erasure of a key is complete only when the wrapper is gone from every copy, or the root is destroyed",
	"backups of the vault directory (the tenant's own backups): a copy taken before erasure still holds the wrapper",
	"the provider's copy: the sealed DEK wrapper was delivered to the provider, which had the DEK in memory during the pass; the provider's copy of the wrapper is deleted at lease end (ADR-045 §4), not confirmed",
	"storage replicas: the client removes each object by name and sees one answer, not the removal on each node",
	"orders kept by any other component of the tenant client: this package does not store orders, so any order store must erase dek_wrapper too",
}

// ErasureReport says what Forget did and what it could not confirm.
type ErasureReport struct {
	KeyErased      bool
	ObjectsRemoved []string
	ObjectsFailed  []string
	NotConfirmed   []string
}

// Forget erases the snapshot's key first, then removes its storage objects, and
// returns a report. Key erasure is the security step: a failed object removal
// does not restore the key. ObjectsFailed can be retried.
func Forget(ctx context.Context, v *KeyVault, remove func(context.Context, string) error,
	id [32]byte, chunks uint32) (ErasureReport, error) {
	rep := ErasureReport{NotConfirmed: append([]string(nil), NotConfirmed...)}
	if chunks > maxManifestChunks {
		// Refused before any erasure: no real snapshot has this many chunks.
		return rep, fmt.Errorf("tenantsnapshot: chunk count %d is above the manifest maximum %d", chunks, maxManifestChunks)
	}
	if err := v.Erase(id); err != nil {
		return rep, err
	}
	rep.KeyErased = true
	_, manifest, sig := ObjectNames(id)
	names := []string{manifest, sig}
	// Counted in 64 bits: a 32-bit product wraps near 2^32 chunks and would end
	// the loop early, leaving objects behind without a word in the report.
	for n := uint64(0); n*ChunksPerObject < uint64(chunks); n++ {
		names = append(names, PackedObjectName(id, uint32(n)))
	}
	for _, name := range names {
		if err := remove(ctx, name); err != nil {
			rep.ObjectsFailed = append(rep.ObjectsFailed, name)
			continue
		}
		rep.ObjectsRemoved = append(rep.ObjectsRemoved, name)
	}
	return rep, nil
}

// SnapshotRecord is what the tenant's client keeps per snapshot for retention.
type SnapshotRecord struct {
	ID             [32]byte
	CreatedAtBlock uint64
	Chunks         uint32
}

// ToForget applies the tenant's retention rule: keep the newest keepLast
// snapshots by CreatedAtBlock and return the rest. The rule is the tenant's
// policy; this is one simple form of it.
func ToForget(records []SnapshotRecord, keepLast int) []SnapshotRecord {
	if keepLast < 0 {
		keepLast = 0
	}
	sorted := append([]SnapshotRecord(nil), records...)
	for i := 1; i < len(sorted); i++ { // insertion sort, newest first
		for j := i; j > 0 && sorted[j].CreatedAtBlock > sorted[j-1].CreatedAtBlock; j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	if len(sorted) <= keepLast {
		return nil
	}
	return sorted[keepLast:]
}
