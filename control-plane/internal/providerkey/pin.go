package providerkey

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrPinChanged is returned when a provider's composite key differs from the key
// pinned on first use. Accepting a change is an explicit choice by the tenant.
var ErrPinChanged = errors.New("providerkey: the provider's key differs from the pinned key; pass the accept-changed-key flag only if the provider rotated it")

type pinFile struct {
	CompositePublicKeyHex string `json:"composite_public_key_hex"`
}

// CheckPin pins the composite key at path on first use. A later, different key is
// refused with ErrPinChanged, unless acceptChange is set, in which case the new key
// replaces the pin. The pin protects what follows first contact: trust in the
// ML-DSA half on first contact rests on the Ed25519 half alone (ADR-053 Amendment 4).
func CheckPin(path string, pub []byte, acceptChange bool) error {
	current := hex.EncodeToString(pub)
	blob, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return writePin(path, current)
	}
	if err != nil {
		return fmt.Errorf("read the key pin: %w", err)
	}
	var pinned pinFile
	if err := json.Unmarshal(blob, &pinned); err != nil {
		return fmt.Errorf("key pin %s is not valid: %w", path, err)
	}
	if pinned.CompositePublicKeyHex == current {
		return nil
	}
	if !acceptChange {
		return ErrPinChanged
	}
	return writePin(path, current)
}

// writePin writes the pin atomically with mode 0600.
func writePin(path, compositeHex string) error {
	blob, err := json.Marshal(pinFile{CompositePublicKeyHex: compositeHex})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pin-*")
	if err != nil {
		return fmt.Errorf("write the key pin: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(blob, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
