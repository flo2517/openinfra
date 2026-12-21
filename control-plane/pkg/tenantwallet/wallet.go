// Package tenantwallet loads the tenant's wallet seed for every tenant tool
// (ADR-062 §3.1-§3.2): the tenant CLI and the Terraform provider both use it,
// so a seed is read the same way everywhere.
//
// The rules are the ones tenantctl has always applied:
//   - the file must not be readable by group or other;
//   - an encrypted keystore is opened with a passphrase, which the caller
//     supplies (a terminal prompt for the CLI, the environment for the
//     provider), never argv;
//   - a legacy raw 32-byte seed still loads, with a warning on the caller's
//     writer, until `tenantctl keystore migrate` replaces it.
//
// The package never writes the seed or the passphrase anywhere but the
// returned buffer, and the caller zeroes that buffer.
package tenantwallet

import (
	"fmt"
	"io"
	"os"

	"github.com/openinfra/network/internal/tenantkeystore"
)

// PassphraseFunc returns the keystore passphrase. It is called only for an
// encrypted keystore. The caller zeroes the returned slice.
type PassphraseFunc func(prompt string) ([]byte, error)

// LoadSeed returns the 32-byte seed at path. The caller zeroes it. Warnings
// go to warn.
func LoadSeed(path string, passphrase PassphraseFunc, warn io.Writer) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read the wallet seed: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("wallet file %s has mode %04o; it must not be readable by group or others (chmod 600)",
			path, info.Mode().Perm())
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the wallet seed: %w", err)
	}
	if tenantkeystore.IsEncrypted(blob) {
		pass, err := passphrase("Keystore passphrase: ")
		if err != nil {
			return nil, err
		}
		defer Zero(pass)
		return tenantkeystore.Open(blob, pass)
	}
	if len(blob) != tenantkeystore.SeedLen {
		return nil, fmt.Errorf("%s is neither a tenant keystore nor a %d-byte seed", path, tenantkeystore.SeedLen)
	}
	fmt.Fprintf(warn, "tenantctl: warning: %s is a plaintext seed; run `tenantctl keystore migrate --wallet %s` to encrypt it\n", path, path)
	seed := make([]byte, len(blob))
	copy(seed, blob)
	Zero(blob)
	return seed, nil
}

// Zero overwrites b. Go's runtime may keep other copies; the claim is limited
// to the buffers this package and its callers own.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
