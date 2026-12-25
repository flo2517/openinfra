package providerkey

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// pinMu serialises every read, check and write of a pin file in this process. Without it, parallel
// first sights each read an empty file and the last rename loses the others' pins, so a later change of a
// lost pin would be a first sight and go unlogged.
var pinMu sync.Mutex

// pinVersion is the pin file's format. Each pin is keyed by genesis, provider account and key
// counter. Version 2 had no counter, so a version 2 file is refused rather than guessed at.
const pinVersion = 3

// ErrPinChanged is returned when this provider's key on this chain differs from the key
// pinned on first use. Accepting a change is an explicit choice by the tenant.
var ErrPinChanged = errors.New("providerkey: this provider's key on this chain differs from the pinned key; pass the accept-changed-key flag only if the provider rotated it")

// ErrPinBehind is returned when a node reports a key counter below the highest one pinned for the provider on this chain.
// The node is behind, or was rolled back, so the retired key must not be taken for the one in force. Accepting a
// change does not lift it.
var ErrPinBehind = errors.New("providerkey: this node reports a key counter below the one pinned for this provider: it is behind, or was rolled back")

// ErrOldPinFormat is returned for a pin file in the old single-key format. That format
// does not say which chain or provider its key is for, so it is not guessed at.
var ErrOldPinFormat = errors.New("providerkey: the pin file is in the old single-key format, which does not say which chain or provider it is for; move it aside and read again to pin per chain and provider")

type pinEntry struct {
	GenesisHex            string `json:"genesis_hex"`
	ProviderAccountHex    string `json:"provider_account_hex"`
	Counter               uint64 `json:"counter"`
	CompositePublicKeyHex string `json:"composite_public_key_hex"`
}

type pinFile struct {
	Version int        `json:"version"`
	Pins    []pinEntry `json:"pins"`
}

// CheckPin pins the composite key of one provider account on one chain, for one key counter, at path.
// The account is the chain's provider id, so the pin follows the provider's record and not
// its signing key. Each (genesis, provider, counter) has its own pin, so a rotation adds an entry and
// keeps the entries of the keys before it: logs written under an older key stay readable.
// A different key for the same (genesis, provider, counter) is ErrPinChanged, unless acceptChange is
// set, in which case the new key replaces that pin. The pin protects what follows first contact: trust
// in the ML-DSA half on first contact rests on the Ed25519 half alone (ADR-053 Amendment 4).
func CheckPin(path string, genesis [32]byte, provider []byte, counter uint64, pub []byte, acceptChange bool) error {
	pinMu.Lock()
	defer pinMu.Unlock()
	current := hex.EncodeToString(pub)
	genesisHex := hex.EncodeToString(genesis[:])
	providerHex := hex.EncodeToString(provider)
	file, found, err := readPin(path)
	var old *oldPinError
	if errors.As(err, &old) {
		if old.key != current {
			return fmt.Errorf("%w (%s)", ErrOldPinFormat, path)
		}
		// The old key is this provider's verified key: it is safe to pin it in the new format.
		file, found, err = pinFile{Version: pinVersion}, false, nil
	}
	if err != nil {
		return err
	}
	if !found {
		file = pinFile{Version: pinVersion}
	}
	if highest, ok := highestCounter(file, genesisHex, providerHex); ok && counter < highest {
		return fmt.Errorf("%w (pinned counter %d, reported %d)", ErrPinBehind, highest, counter)
	}
	for i, entry := range file.Pins {
		if entry.GenesisHex != genesisHex || entry.ProviderAccountHex != providerHex || entry.Counter != counter {
			continue
		}
		if entry.CompositePublicKeyHex == current {
			return nil
		}
		if !acceptChange {
			return ErrPinChanged
		}
		file.Pins[i].CompositePublicKeyHex = current
		return writePin(path, file)
	}
	file.Pins = append(file.Pins, pinEntry{GenesisHex: genesisHex, ProviderAccountHex: providerHex, Counter: counter, CompositePublicKeyHex: current})
	return writePin(path, file)
}

// HighestPinnedCounter returns the highest key counter pinned for (genesis, provider) at path, and found false when none is.
func HighestPinnedCounter(path string, genesis [32]byte, provider []byte) (uint64, bool, error) {
	pinMu.Lock()
	defer pinMu.Unlock()
	file, found, err := readPin(path)
	if err != nil || !found {
		return 0, false, err
	}
	highest, ok := highestCounter(file, hex.EncodeToString(genesis[:]), hex.EncodeToString(provider))
	return highest, ok, nil
}

// highestCounter is the highest counter pinned for one (genesis, provider) in file.
func highestCounter(file pinFile, genesisHex, providerHex string) (uint64, bool) {
	var highest uint64
	found := false
	for _, entry := range file.Pins {
		if entry.GenesisHex == genesisHex && entry.ProviderAccountHex == providerHex && (!found || entry.Counter > highest) {
			highest, found = entry.Counter, true
		}
	}
	return highest, found
}

// PinnedKey returns the composite key pinned for (genesis, provider, counter) at path, and found false when there is
// none. It reads the pin only; a caller that needs the pin to be checked uses CheckPin.
func PinnedKey(path string, genesis [32]byte, provider []byte, counter uint64) ([]byte, bool, error) {
	pinMu.Lock()
	defer pinMu.Unlock()
	file, found, err := readPin(path)
	if err != nil || !found {
		return nil, false, err
	}
	genesisHex := hex.EncodeToString(genesis[:])
	providerHex := hex.EncodeToString(provider)
	for _, entry := range file.Pins {
		if entry.GenesisHex == genesisHex && entry.ProviderAccountHex == providerHex && entry.Counter == counter {
			key, err := hex.DecodeString(entry.CompositePublicKeyHex)
			if err != nil {
				return nil, false, fmt.Errorf("key pin %s: %w", path, err)
			}
			return key, true, nil
		}
	}
	return nil, false, nil
}

// readPin returns the pin file, or found false when there is none yet. A file in the old
// single-key format is migrated only when its key is the one just verified: then it is
// this provider's key on this chain. Any other old file is refused.
func readPin(path string) (pinFile, bool, error) {
	blob, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return pinFile{}, false, nil
	}
	if err != nil {
		return pinFile{}, false, fmt.Errorf("read the key pin: %w", err)
	}
	var file pinFile
	if err := json.Unmarshal(blob, &file); err != nil {
		return pinFile{}, false, fmt.Errorf("key pin %s is not valid: %w", path, err)
	}
	if file.Version == 0 && file.Pins == nil {
		var old struct {
			CompositePublicKeyHex string `json:"composite_public_key_hex"`
		}
		if err := json.Unmarshal(blob, &old); err == nil && old.CompositePublicKeyHex != "" {
			return pinFile{}, false, &oldPinError{path: path, key: old.CompositePublicKeyHex}
		}
		return pinFile{}, false, fmt.Errorf("key pin %s has no version", path)
	}
	if file.Version == 2 {
		return pinFile{}, false, fmt.Errorf("key pin %s is in the version 2 format, which pins one key per provider and not one per key counter; move it aside and read again to pin per counter", path)
	}
	if file.Version != pinVersion {
		return pinFile{}, false, fmt.Errorf("key pin %s is version %d, this reader reads version %d", path, file.Version, pinVersion)
	}
	return file, true, nil
}

// oldPinError carries the key of an old single-key pin, so CheckPin can migrate it when
// it is the verified key.
type oldPinError struct {
	path string
	key  string
}

func (e *oldPinError) Error() string { return ErrOldPinFormat.Error() }
func (e *oldPinError) Unwrap() error { return ErrOldPinFormat }

// writePin writes the pin atomically with mode 0600.
func writePin(path string, file pinFile) error {
	blob, err := json.Marshal(file)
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
