package blockchainbridge

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/openinfra/network/internal/compositesig"
)

// PublicKey implements eventlog.Signer -- an alias for Account(), so
// internal/eventlog can depend on a small local interface (see its Signer
// doc comment) instead of importing this package.
func (r *Registrar) PublicKey() [ed25519.PublicKeySize]byte {
	return r.account
}

// Sign implements eventlog.Signer: a raw Ed25519 signature over payload
// using this Registrar's existing bridge-account private key -- the exact
// key EnsureActive/EnsureLeaseActive/EnsureLeaseCompleted already use to
// sign every on-chain extrinsic this Control Plane submits (registrar.go,
// "Substrate signer key must use Ed25519"). ADR-039 §3 reuses this key
// for Control-Plane-originated event_log entries specifically so no new
// key type or enrollment ceremony is introduced: this is a raw Ed25519
// signature over payload directly (not the SCALE-encoded extrinsic
// envelope signCall builds for a chain submission) -- an event_log entry
// is never itself submitted as a chain extrinsic, so it has no SCALE
// payload, era, nonce, or runtime-version binding to include.
func (r *Registrar) Sign(payload []byte) [ed25519.SignatureSize]byte {
	var signature [ed25519.SignatureSize]byte
	copy(signature[:], ed25519.Sign(r.privateKey, payload))
	return signature
}

// SetCompositeIdentity gives the Registrar its ADR-050 composite identity for
// event-log signing (eventlog.CompositeSigner). The composite key's Ed25519
// half must be this Registrar's own bridge-account key, so the on-chain
// account and the event-log signer identity never diverge.
func (r *Registrar) SetCompositeIdentity(key *compositesig.PrivateKey) error {
	if key == nil {
		r.composite = nil
		return nil
	}
	if string(key.PublicKey()[:ed25519.PublicKeySize]) != string(r.account[:]) {
		return errors.New("composite identity must be built on the bridge-account Ed25519 key")
	}
	r.composite = key
	return nil
}

// LoadCompositeIdentity builds the composite identity from the bridge-account
// Ed25519 key plus a 32-byte ML-DSA seed stored at seedPath.
//
//   - A missing file is created with fresh randomness, mode 0600, and never
//     overwritten: it is written to a temporary file, fsynced, and hard-linked
//     into place (which fails if seedPath appeared meanwhile), then the
//     directory is fsynced, so a crash can leave no short or empty seed file.
//   - An existing file is refused unless it is exactly 32 bytes and has no group
//     or other permission bits (like ssh refusing a world-readable private key):
//     the seed is as sensitive as the bridge key, so a loosely protected one is
//     treated as already disclosed rather than used.
func (r *Registrar) LoadCompositeIdentity(seedPath string) error {
	seed, err := readCompositeSeed(seedPath)
	if errors.Is(err, os.ErrNotExist) {
		fresh := make([]byte, 32)
		if _, err := rand.Read(fresh); err != nil {
			return fmt.Errorf("generate ML-DSA seed: %w", err)
		}
		if err := createSeedFile(seedPath, fresh); err != nil {
			return err
		}
		// Read back through the same checks, so what is used is what is on disk
		// (and a concurrent creator's file wins, never ours over theirs).
		if seed, err = readCompositeSeed(seedPath); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	key, err := compositesig.NewPrivateKey(compositesig.Composite65, append(append([]byte(nil), r.privateKey.Seed()...), seed...))
	if err != nil {
		return err
	}
	return r.SetCompositeIdentity(key)
}

// readCompositeSeed opens seedPath and checks the mode and size of the file it
// actually opened (fstat, not a path-based stat, so the file cannot be swapped
// between the check and the read). A missing file is os.ErrNotExist.
func readCompositeSeed(seedPath string) ([]byte, error) {
	file, err := os.Open(seedPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		return nil, fmt.Errorf("open ML-DSA seed file: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat ML-DSA seed file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("ML-DSA seed file %s is not a regular file", seedPath)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("ML-DSA seed file %s has mode %#o: it must not be accessible by group or others (chmod 600)", seedPath, perm)
	}
	seed, err := io.ReadAll(io.LimitReader(file, 64))
	if err != nil {
		return nil, fmt.Errorf("read ML-DSA seed file: %w", err)
	}
	if len(seed) != 32 {
		return nil, fmt.Errorf("ML-DSA seed file must be exactly 32 bytes, got %d", len(seed))
	}
	return seed, nil
}

// createSeedFile durably creates seedPath with content, mode 0600, failing
// (without touching it) if it already exists.
func createSeedFile(seedPath string, content []byte) error {
	dir := filepath.Dir(seedPath)
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		return fmt.Errorf("generate ML-DSA seed temp name: %w", err)
	}
	tmpPath := seedPath + ".tmp-" + hex.EncodeToString(suffix)
	tmp, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create ML-DSA seed file: %w", err)
	}
	cleanup := func() { _ = os.Remove(tmpPath) }
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write ML-DSA seed file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("fsync ML-DSA seed file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close ML-DSA seed file: %w", err)
	}
	// Link, not rename: rename would silently replace a seed another process
	// created in the meantime, and the identity must never change under it.
	err = os.Link(tmpPath, seedPath)
	cleanup()
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil // somebody else created it first; the caller reads theirs
		}
		return fmt.Errorf("install ML-DSA seed file: %w", err)
	}
	if d, err := os.Open(dir); err == nil {
		syncErr := d.Sync()
		_ = d.Close()
		if syncErr != nil {
			return fmt.Errorf("fsync ML-DSA seed directory: %w", syncErr)
		}
	}
	return nil
}

// CompositePublicKey implements eventlog.CompositeSigner: nil when the
// Registrar has no composite identity (event-log entries stay legacy).
func (r *Registrar) CompositePublicKey() []byte {
	if r.composite == nil {
		return nil
	}
	return r.composite.PublicKey()
}

// SignComposite implements eventlog.CompositeSigner under the event-log
// composite context.
func (r *Registrar) SignComposite(payload []byte) ([]byte, error) {
	if r.composite == nil {
		return nil, errors.New("no composite identity configured")
	}
	return r.composite.Sign(eventlogCompositeContext, payload)
}

// eventlogCompositeContext equals eventlog.CompositeContext; duplicated as a
// literal because internal/eventlog deliberately does not import this package
// (a test pins the two together).
const eventlogCompositeContext = "openinfra/eventlog/v1"
