package queuequorum

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// Pins are the node keys the producer has accepted for each provider, per queue version
// (QG37): one key per provider. A key that is not the pinned one does not vote until
// repair, so a provider that lost its disk and came back with a new key cannot confirm
// an entry it never held. The file is written durably before a key's first vote counts.
type Pins struct {
	path string
	mu   sync.Mutex
	m    map[string]string // "<version>/<provider hex>" -> node key hex
}

const pinsFile = "pins.json"

// OpenPins loads the pin file in dir. A missing file is created on first use, unless the
// queue already has entries: then the producer refuses to start without its pins (QG37),
// and the file must be restored from backup.
func OpenPins(dir string, queueHasEntries bool) (*Pins, error) {
	path := filepath.Join(dir, pinsFile)
	p := &Pins{path: path, m: map[string]string{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if queueHasEntries {
			return nil, fmt.Errorf("the pin file %s is missing for a queue that has entries: refusing to start; restore the file from backup (QG37)", path)
		}
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &p.m); err != nil {
		return nil, fmt.Errorf("pin file %s: %w", path, err)
	}
	return p, nil
}

func pinKey(version uint32, provider [32]byte) string {
	return fmt.Sprintf("%d/%s", version, hex.EncodeToString(provider[:]))
}

// Lookup returns the node key pinned for a provider in a queue version.
func (p *Pins) Lookup(version uint32, provider [32]byte) ([32]byte, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out [32]byte
	v, ok := p.m[pinKey(version, provider)]
	if !ok {
		return out, false
	}
	b, err := hex.DecodeString(v)
	if err != nil || len(b) != 32 {
		return out, false
	}
	copy(out[:], b)
	return out, true
}

// Pin records a provider's key for a queue version, durably, before it may vote. A
// different key already pinned is an error: repair decides, not the producer.
func (p *Pins) Pin(version uint32, provider, key [32]byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := pinKey(version, provider)
	if old, ok := p.m[k]; ok {
		if old == hex.EncodeToString(key[:]) {
			return nil
		}
		return fmt.Errorf("provider already pinned to another node key for version %d (QG37)", version)
	}
	p.m[k] = hex.EncodeToString(key[:])
	return p.writeLocked()
}

func (p *Pins) writeLocked() error {
	data, err := json.MarshalIndent(p.m, "", "  ")
	if err != nil {
		return err
	}
	tmp := p.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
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
	if err := os.Rename(tmp, p.path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(p.path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
