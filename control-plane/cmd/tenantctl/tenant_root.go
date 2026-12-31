package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/openinfra/network/internal/tenantkeystore"
	"github.com/openinfra/network/internal/tenantsecrets"
)

// The tenant secrets root (TSR) is a long-lived secret, like the wallet seed,
// so its file is sealed under a passphrase. A file written before
// that is a plain 32-byte seed: it keeps working, and it is sealed in place at
// its next use on a terminal. Without a terminal it stays as it is, with a
// warning, because no prompt may read a script's stdin.

// loadTenantRoot opens the secrets root at path, prompting for its passphrase
// when the file is sealed.
func loadTenantRoot(path string) (*tenantsecrets.Root, error) {
	raw, err := readOwnerOnlyFile(path)
	if err != nil {
		return nil, fmt.Errorf("tenantsecrets: read the seed file: %w", err)
	}
	if tenantkeystore.IsEncrypted(raw) {
		pass, err := promptPassphrase("secrets root passphrase: ")
		if err != nil {
			return nil, err
		}
		defer zeroBytes(pass)
		seed, err := tenantkeystore.Open(raw, pass)
		if err != nil {
			return nil, fmt.Errorf("open the secrets root: %w", err)
		}
		defer zeroBytes(seed)
		return tenantsecrets.RootFromSeed(seed)
	}
	// The bytes read above are used: a second read of the path could be another file.
	defer zeroBytes(raw)
	if len(raw) != tenantsecrets.SeedSize {
		return nil, fmt.Errorf("%w: %d bytes", tenantsecrets.ErrBadSeedFile, len(raw))
	}
	root, err := tenantsecrets.RootFromSeed(raw)
	if err != nil {
		return nil, err
	}
	sealLegacyRoot(path, root)
	return root, nil
}

// sealLegacyRoot seals a plain seed file in place, on a terminal only.
func sealLegacyRoot(path string, root *tenantsecrets.Root) {
	if !stdinIsTerminal() {
		fmt.Fprintf(os.Stderr, "tenantctl: warning: %s is a plaintext secrets root; open it from a terminal once to seal it under a passphrase\n", path)
		return
	}
	seed := root.Seed()
	defer zeroBytes(seed)
	fmt.Fprintf(os.Stderr, "tenantctl: %s is a plaintext secrets root; it is sealed under a passphrase now. Losing the passphrase means rebuilding the root from its recovery phrase (secrets recover).\n", path)
	if err := sealAndWrite(seed, path, true); err != nil {
		fmt.Fprintf(os.Stderr, "tenantctl: warning: %s stays plaintext: %v\n", path, err)
		return
	}
	fmt.Fprintf(os.Stderr, "tenantctl: sealed the secrets root at %s under a passphrase\n", path)
}

// saveTenantRoot writes a new sealed secrets root at path. It refuses an
// existing file before it prompts, and never overwrites one.
func saveTenantRoot(root *tenantsecrets.Root, path string) error {
	if _, err := os.Lstat(path); err == nil {
		return tenantsecrets.ErrRootExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("tenantsecrets: check the seed file: %w", err)
	}
	seed := root.Seed()
	defer zeroBytes(seed)
	return sealAndWrite(seed, path, false)
}

// readOwnerOnlyFile reads a secret file that group and others must not read,
// the rule the wallet seed reader applies. The mode is checked on the opened
// file, so the check and the read are the same file.
func readOwnerOnlyFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s has mode %04o; it must not be readable by group or others (chmod 600)",
			path, info.Mode().Perm())
	}
	return io.ReadAll(f)
}
