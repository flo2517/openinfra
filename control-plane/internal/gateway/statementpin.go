package gateway

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/blake2b"
)

// The statement pin (ADR-069 Amendment 3). Each provider account on one
// genesis has one pinned composite key, with the chain Ed25519 key it was verified under. A key is pinned
// only after a probe succeeds with it. A different composite key replaces the pin, at most once per
// ReplaceWindow, and the replacement is logged with the old and new fingerprints. A pin under a chain key
// that has rotated is dropped, not kept.

// ReplaceWindow is the minimum time between two replacements of one account's pin .
const ReplaceWindow = 10 * time.Minute

// ErrReplaceLimited is returned when a replacement is due but one happened within ReplaceWindow. The lease
// stays closed until the window ends.
var ErrReplaceLimited = errors.New("gateway: the pinned key was replaced within the last 10 minutes; the lease stays closed until then")

// ErrFingerprintMismatch is returned when a statement's key does not hash to the fingerprint the signed
// lease record names .
var ErrFingerprintMismatch = errors.New("gateway: the statement's key does not match the key_fingerprint of the signed lease record")

// Fingerprint is BLAKE2b-256 of a composite public key, as in the lease record (ADR-069 Amendment 3).
func Fingerprint(composite []byte) [32]byte {
	return blake2b.Sum256(composite)
}

const pinStoreVersion = 1

type pinRecord struct {
	GenesisHex     string  `json:"genesis_hex"`
	AccountHex     string  `json:"account_hex"`
	ChainKeyHex    string  `json:"chain_ed25519_hex"`
	CompositeHex   string  `json:"composite_hex"`
	FingerprintHex string  `json:"fingerprint_hex"`
	Replacements   []int64 `json:"replacements,omitempty"`
}

type pinFileBody struct {
	Version int         `json:"version"`
	Pins    []pinRecord `json:"pins"`
}

// pinStore keeps the pins on disk. One mutex covers every read, check and write, so parallel
// first sights cannot lose each other's pins. Each route has its own prober, and all of them use one
// file, so the mutex is the file's: every store of one path shares it.
type pinStore struct {
	mu   *sync.Mutex
	path string
	now  func() time.Time
}

// pinFileLocks holds one mutex per pin file, by absolute path.
var pinFileLocks sync.Map

func newPinStore(path string, now func() time.Time) *pinStore {
	key := path
	if abs, err := filepath.Abs(path); err == nil {
		key = abs
	}
	mu, _ := pinFileLocks.LoadOrStore(key, &sync.Mutex{})
	return &pinStore{mu: mu.(*sync.Mutex), path: path, now: now}
}

func (s *pinStore) read() (pinFileBody, error) {
	blob, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return pinFileBody{Version: pinStoreVersion}, nil
	}
	if err != nil {
		return pinFileBody{}, fmt.Errorf("gateway: read the statement pins: %w", err)
	}
	var f pinFileBody
	if err := json.Unmarshal(blob, &f); err != nil {
		return pinFileBody{}, fmt.Errorf("gateway: statement pins %s are not valid: %w", s.path, err)
	}
	if f.Version != pinStoreVersion {
		return pinFileBody{}, fmt.Errorf("gateway: statement pins %s are version %d, this reader reads %d", s.path, f.Version, pinStoreVersion)
	}
	return f, nil
}

// write replaces the file atomically with mode 0600.
func (s *pinStore) write(f pinFileBody) error {
	blob, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".pins-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(blob, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	// The data reaches the disk before the rename, so a power loss cannot leave an empty or cut file.
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}

func findPin(f pinFileBody, genesis, account [32]byte) int {
	g, a := hex.EncodeToString(genesis[:]), hex.EncodeToString(account[:])
	for i, p := range f.Pins {
		if p.GenesisHex == g && p.AccountHex == a {
			return i
		}
	}
	return -1
}

// Pinned returns the pinned composite key and its chain key for (genesis, account), and whether there is one.
func (s *pinStore) Pinned(genesis, account [32]byte) (composite, chainKey []byte, ok bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return nil, nil, false, err
	}
	i := findPin(f, genesis, account)
	if i < 0 {
		return nil, nil, false, nil
	}
	composite, err = hex.DecodeString(f.Pins[i].CompositeHex)
	if err != nil {
		return nil, nil, false, fmt.Errorf("gateway: statement pin is malformed: %w", err)
	}
	chainKey, err = hex.DecodeString(f.Pins[i].ChainKeyHex)
	if err != nil {
		return nil, nil, false, fmt.Errorf("gateway: statement pin is malformed: %w", err)
	}
	return composite, chainKey, true, nil
}

// PinOutcome says what a commit did.
type PinOutcome struct {
	First      bool     // no pin existed for the account
	Unchanged  bool     // the same composite key was already pinned
	OldFP      [32]byte // the replaced key's fingerprint, when Replaced
	NewFP      [32]byte
	Replaced   bool
	ReplacedAt time.Time
}

// Commit pins composite for (genesis, account) under chainKey. It is called only after a probe succeeded
// with that key. A first sight is pinned; the same key is a no-op; a different key replaces the pin at most
// once per ReplaceWindow, and within the window it returns ErrReplaceLimited and changes nothing.
func (s *pinStore) Commit(genesis, account [32]byte, chainKey, composite []byte) (PinOutcome, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return PinOutcome{}, err
	}
	now := s.now()
	newFP := Fingerprint(composite)
	rec := pinRecord{
		GenesisHex: hex.EncodeToString(genesis[:]), AccountHex: hex.EncodeToString(account[:]),
		ChainKeyHex: hex.EncodeToString(chainKey), CompositeHex: hex.EncodeToString(composite),
		FingerprintHex: hex.EncodeToString(newFP[:]),
	}
	i := findPin(f, genesis, account)
	if i < 0 {
		f.Pins = append(f.Pins, rec)
		return PinOutcome{First: true, NewFP: newFP}, s.write(f)
	}
	old := f.Pins[i]
	if bytes.Equal(pinHex(old.CompositeHex), composite) && bytes.Equal(pinHex(old.ChainKeyHex), chainKey) {
		return PinOutcome{Unchanged: true, NewFP: newFP}, nil
	}
	// Keep only the replacements inside the window; a replacement is allowed when none is in it.
	var recent []int64
	for _, ts := range old.Replacements {
		if now.Sub(time.Unix(ts, 0)) < ReplaceWindow {
			recent = append(recent, ts)
		}
	}
	if len(recent) > 0 {
		f.Pins[i].Replacements = recent
		_ = s.write(f) // the pruned window is kept even when the replacement is refused
		return PinOutcome{}, ErrReplaceLimited
	}
	var oldFP [32]byte
	copy(oldFP[:], pinHex(old.FingerprintHex))
	rec.Replacements = append(recent, now.Unix())
	f.Pins[i] = rec
	return PinOutcome{Replaced: true, OldFP: oldFP, NewFP: newFP, ReplacedAt: now}, s.write(f)
}

func pinHex(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}
