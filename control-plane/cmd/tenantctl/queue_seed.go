package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/tenantkeystore"
	"github.com/openinfra/network/pkg/tenantwallet"
)

// mldsaSeedPath is the ML-DSA seed file next to the wallet (ADR-050 pattern:
// `<key>.mldsa`, mode 0600). The producer composite key for `queue send` uses
// it; the Ed25519 account key stays in the wallet.
func mldsaSeedPath(walletPath string) string {
	return walletPath + ".mldsa"
}

// loadOrCreateMLDSASeed returns the tenant's ML-DSA seed.
//
//   - A plaintext wallet keeps a plaintext 0600 seed file (compositesig rules).
//   - A passphrase-sealed wallet gets a seed file sealed with the same
//     passphrase (tenantkeystore.Seal), so the seed is never the weak link.
//   - A sealed wallet with an unsealed seed file beside it is refused. There
//     is no silent migration: the operator decides what to do with the file.
//
// The seed is never printed or logged. The caller zeroes the returned slice.
func loadOrCreateMLDSASeed(walletPath string, passphrase tenantwallet.PassphraseFunc) ([]byte, error) {
	walletBlob, err := os.ReadFile(walletPath)
	if err != nil {
		return nil, fmt.Errorf("read the wallet: %w", err)
	}
	seedPath := mldsaSeedPath(walletPath)
	if !tenantkeystore.IsEncrypted(walletBlob) {
		return compositesig.LoadOrCreateSeedFile(seedPath)
	}
	return loadOrCreateSealedMLDSASeed(seedPath, passphrase)
}

func loadOrCreateSealedMLDSASeed(seedPath string, passphrase tenantwallet.PassphraseFunc) ([]byte, error) {
	blob, err := os.ReadFile(seedPath)
	if errors.Is(err, os.ErrNotExist) {
		return createSealedMLDSASeed(seedPath, passphrase)
	}
	if err != nil {
		return nil, fmt.Errorf("read the ML-DSA seed: %w", err)
	}
	if !tenantkeystore.IsEncrypted(blob) {
		return nil, fmt.Errorf("%s is an unsealed ML-DSA seed beside a passphrase-sealed wallet: refusing to use it. "+
			"Move it out of the way yourself, or re-seal it, then run again. The tool will not migrate it silently", seedPath)
	}
	info, err := os.Stat(seedPath)
	if err != nil {
		return nil, fmt.Errorf("stat the ML-DSA seed: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("ML-DSA seed file %s has mode %04o; it must not be readable by group or others (chmod 600)",
			seedPath, info.Mode().Perm())
	}
	pass, err := passphrase("Keystore passphrase: ")
	if err != nil {
		return nil, err
	}
	defer tenantwallet.Zero(pass)
	seed, err := tenantkeystore.Open(blob, pass)
	if err != nil {
		return nil, fmt.Errorf("open the sealed ML-DSA seed: %w", err)
	}
	if len(seed) != compositesig.MLDSASeedSize {
		tenantwallet.Zero(seed)
		return nil, fmt.Errorf("sealed ML-DSA seed holds %d bytes, want %d", len(seed), compositesig.MLDSASeedSize)
	}
	return seed, nil
}

// createSealedMLDSASeed writes a fresh sealed seed, creating the file only if
// it does not exist (O_EXCL), so a concurrent creator cannot be overwritten.
func createSealedMLDSASeed(seedPath string, passphrase tenantwallet.PassphraseFunc) ([]byte, error) {
	seed := make([]byte, compositesig.MLDSASeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("random ML-DSA seed: %w", err)
	}
	pass, err := passphrase("Keystore passphrase: ")
	if err != nil {
		tenantwallet.Zero(seed)
		return nil, err
	}
	defer tenantwallet.Zero(pass)
	sealed, err := tenantkeystore.Seal(seed, pass)
	if err != nil {
		tenantwallet.Zero(seed)
		return nil, fmt.Errorf("seal the ML-DSA seed: %w", err)
	}
	if err := writeNewFile0600(seedPath, sealed); err != nil {
		tenantwallet.Zero(seed)
		return nil, err
	}
	return seed, nil
}

func writeNewFile0600(path string, content []byte) error {
	dir := filepath.Dir(path)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create the ML-DSA seed file: %w", err)
	}
	if _, err := f.Write(content); err != nil {
		f.Close()
		os.Remove(path)
		return fmt.Errorf("write the ML-DSA seed file: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return fmt.Errorf("sync the ML-DSA seed file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close the ML-DSA seed file: %w", err)
	}
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open the seed directory: %w", err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("sync the seed directory: %w", err)
	}
	return nil
}

// migrateMLDSASeed seals the plaintext ML-DSA seed beside a wallet with pass, the
// passphrase the wallet is being sealed with. A seed that is already sealed must
// open with pass, which makes a rerun after an interruption safe. No seed file
// is a wallet without one: nothing to do. The seed is written before the wallet
// is sealed, so an interruption leaves a rerun that finds a sealed seed.
func migrateMLDSASeed(seedPath string, pass []byte) error {
	blob, err := os.ReadFile(seedPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the ML-DSA seed: %w", err)
	}
	if tenantkeystore.IsEncrypted(blob) {
		check, err := tenantkeystore.Open(blob, pass)
		if err != nil {
			return fmt.Errorf("the ML-DSA seed beside the wallet is sealed with a different passphrase: nothing was changed")
		}
		zeroBytes(check)
		return nil
	}
	if len(blob) != compositesig.MLDSASeedSize {
		return fmt.Errorf("%s is not a %d-byte ML-DSA seed: nothing was changed", seedPath, compositesig.MLDSASeedSize)
	}
	seed := make([]byte, len(blob))
	copy(seed, blob)
	zeroBytes(blob)
	defer zeroBytes(seed)
	sealed, err := tenantkeystore.Seal(seed, pass)
	if err != nil {
		return fmt.Errorf("seal the ML-DSA seed: %w", err)
	}
	check, err := tenantkeystore.Open(sealed, pass)
	if err != nil {
		return fmt.Errorf("self-check of the sealed ML-DSA seed failed: %w", err)
	}
	zeroBytes(check)
	return writeAtomic(seedPath, sealed, true)
}
