package compositesig

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// MLDSASeedSize is the size of the ML-DSA half of a composite seed file.
const MLDSASeedSize = SeedSize - 32

// ReadSeedFile opens path and returns the 32-byte ML-DSA seed it holds (the
// ML-DSA half of a composite seed file, written by LoadOrCreateSeedFile).
func ReadSeedFile(path string) ([]byte, error) {
	return readSeedFile(path, MLDSASeedSize)
}

// ReadCompositeSeedFile opens path and returns the full 64-byte composite seed
// (ed25519_seed || mldsa_seed) a tenant's TSI key is derived from. It applies
// the same checks as ReadSeedFile.
func ReadCompositeSeedFile(path string) ([]byte, error) {
	return readSeedFile(path, SeedSize)
}

// readSeedFile opens path and returns exactly size bytes from it, after
// checking the mode and type of the file it actually opened (fstat, not a
// path-based stat, so the file cannot be swapped between the check and the
// read). A missing file is os.ErrNotExist. The file must be a regular file with
// no group or other permission bits (like ssh refusing a world-readable private
// key): the seed is as sensitive as the Ed25519 key it extends, so a loosely
// protected one is treated as already disclosed rather than used.
func readSeedFile(path string, size int) ([]byte, error) {
	file, err := os.Open(path)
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
		return nil, fmt.Errorf("ML-DSA seed file %s is not a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("ML-DSA seed file %s has mode %#o: it must not be accessible by group or others (chmod 600)", path, perm)
	}
	// One byte past the size, so a longer file is seen as too long, not cut.
	seed, err := io.ReadAll(io.LimitReader(file, int64(size)+1))
	if err != nil {
		return nil, fmt.Errorf("read seed file: %w", err)
	}
	if len(seed) != size {
		return nil, fmt.Errorf("seed file must be exactly %d bytes, got %d", size, len(seed))
	}
	return seed, nil
}

// CreateCompositeSeedFile durably creates path with a full 64-byte composite
// seed, mode 0600, failing without touching an existing file (see
// CreateSeedFile).
func CreateCompositeSeedFile(path string, seed []byte) error {
	if len(seed) != SeedSize {
		return fmt.Errorf("compositesig: composite seed must be %d bytes, got %d", SeedSize, len(seed))
	}
	return CreateSeedFile(path, seed)
}

// LoadOrCreateSeedFile returns the ML-DSA seed stored at path, creating it with
// fresh randomness (mode 0600) when it does not exist. An existing file is
// never overwritten, and is read back through ReadSeedFile's checks either way,
// so what is used is what is on disk (a concurrent creator's file wins).
func LoadOrCreateSeedFile(path string) ([]byte, error) {
	seed, err := ReadSeedFile(path)
	if errors.Is(err, os.ErrNotExist) {
		fresh := make([]byte, MLDSASeedSize)
		if _, err := rand.Read(fresh); err != nil {
			return nil, fmt.Errorf("generate ML-DSA seed: %w", err)
		}
		if err := CreateSeedFile(path, fresh); err != nil {
			return nil, err
		}
		return ReadSeedFile(path)
	}
	return seed, err
}

// CreateSeedFile durably creates path with content, mode 0600, failing
// (without touching it) if it already exists: it is written to a temporary
// file, fsynced, and hard-linked into place (which fails if path appeared
// meanwhile), then the directory is fsynced, so a crash can leave no short or
// empty seed file. If somebody else created path first it returns nil and the
// caller reads theirs.
func CreateSeedFile(path string, content []byte) error {
	dir := filepath.Dir(path)
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		return fmt.Errorf("generate ML-DSA seed temp name: %w", err)
	}
	tmpPath := path + ".tmp-" + hex.EncodeToString(suffix)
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
	err = os.Link(tmpPath, path)
	cleanup()
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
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
