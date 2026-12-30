package queuequorum

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// Pins are the node keys the producer has accepted for each provider, per chain, queue and
// queue version (QG37, QG55). One key per provider. A key that is not the pinned one does not
// vote until repair. A pin is on disk before its key's first vote counts (QG55a).
type Pins struct {
	path    string
	genesis [32]byte
	queueID []byte
	version uint32
	newOK   bool // an explicit new-version act (QG58): a first pin above sequence 1 needs it
	mu      sync.Mutex
	m       map[string]string // "<version>/<provider hex>" -> node key hex
}

// Binds reports whether these pins belong to this chain, queue and version (QG58). A producer
// refuses an entry whose queue is not bound here.
func (p *Pins) Binds(genesis [32]byte, queueID []byte, version uint32) bool {
	return p.genesis == genesis && bytes.Equal(p.queueID, queueID) && p.version == version
}

// HasVersion reports whether the file already holds a pin for the bound version.
func (p *Pins) HasVersion() bool { return p.HoldsPinsAt(p.version) }

// HoldsPinsAt reports whether the file holds a pin for version, or for any version when version is 0 (not known).
func (p *Pins) HoldsPinsAt(version uint32) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	prefix := strconv.FormatUint(uint64(version), 10) + "/"
	for k := range p.m {
		if version == 0 || strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

// AllowNewVersion is the explicit act that lets a version with no pins take its first pin at a
// sequence above 1 (QG58). The producer never sets it.
func (p *Pins) AllowNewVersion() { p.newOK = true }

// NewVersionAllowed reports whether AllowNewVersion was called.
func (p *Pins) NewVersionAllowed() bool { return p.newOK }

// PinFileName names the pin file of one queue on one chain (QG55c): two queues, or the same
// queue on two chains, never share a file.
func PinFileName(genesis [32]byte, queueID []byte) string {
	q := sha256.Sum256(queueID)
	return fmt.Sprintf("pins-%s-%s.json", hex.EncodeToString(genesis[:]), hex.EncodeToString(q[:]))
}

// OpenPins loads the pin file of one queue in dir. hasEntries says whether this queue already
// holds entries for this version (the caller reads its own store). Then the file must exist
// and must hold a pin for that version: a missing file, an empty map, or no pin for the version
// refuses to start (QG37, QG55b, QG55c). A file that is null or holds a malformed key or value
// refuses too.
func OpenPins(dir string, genesis [32]byte, queueID []byte, version uint32, hasEntries bool) (*Pins, error) {
	path := filepath.Join(dir, PinFileName(genesis, queueID))
	p := &Pins{path: path, genesis: genesis, queueID: append([]byte(nil), queueID...), version: version, m: map[string]string{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if hasEntries {
			return nil, fmt.Errorf("the pin file %s is missing for a queue that has entries at version %d: refusing to start; restore it from backup (QG37)", path, version)
		}
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return nil, fmt.Errorf("pin file %s is null: refusing to start (QG55b)", path)
	}
	var m map[string]string
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("pin file %s: %w", path, err)
	}
	if m == nil {
		return nil, fmt.Errorf("pin file %s is empty: refusing to start (QG55b)", path)
	}
	forVersion := 0
	for k, v := range m {
		if err := checkPinEntry(k, v); err != nil {
			return nil, fmt.Errorf("pin file %s: %w (QG55b)", path, err)
		}
		if strings.HasPrefix(k, strconv.FormatUint(uint64(version), 10)+"/") {
			forVersion++
		}
	}
	if hasEntries && forVersion == 0 {
		return nil, fmt.Errorf("the queue has entries at version %d but its pin file has no pin for that version: refusing to start (QG55c)", version)
	}
	p.m = m
	return p, nil
}

func checkPinEntry(k, v string) error {
	ver, prov, ok := strings.Cut(k, "/")
	if !ok {
		return fmt.Errorf("pin key %q is malformed", k)
	}
	if _, err := strconv.ParseUint(ver, 10, 32); err != nil {
		return fmt.Errorf("pin key %q has a bad version", k)
	}
	if b, err := hex.DecodeString(prov); err != nil || len(b) != 32 {
		return fmt.Errorf("pin key %q has a bad provider", k)
	}
	if b, err := hex.DecodeString(v); err != nil || len(b) != 32 {
		return fmt.Errorf("pin for %q has a bad node key", k)
	}
	return nil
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

// Pin records a provider's key for a queue version. The key enters the in-memory map only
// after its file is on disk (QG55a): a failed write leaves no pin, so no vote counts.
// A different key already pinned is an error: repair decides, not the producer.
func (p *Pins) Pin(version uint32, provider, key [32]byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := pinKey(version, provider)
	want := hex.EncodeToString(key[:])
	if old, ok := p.m[k]; ok {
		if old == want {
			return nil
		}
		return fmt.Errorf("provider already pinned to another node key for version %d (QG37)", version)
	}
	next := make(map[string]string, len(p.m)+1)
	for kk, vv := range p.m {
		next[kk] = vv
	}
	next[k] = want
	if err := writeFileDurably(p.path, next); err != nil {
		return fmt.Errorf("pin not written, no vote for this key: %w", err)
	}
	p.m = next
	return nil
}

func writeFileDurably(path string, m map[string]string) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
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
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
