package queuenode

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/openinfra/network/internal/callerauth"
)

// ErrReplayed is returned when a signed request was already accepted.
var ErrReplayed = errors.New("queuenode: request was already accepted (replay)")

// replayCache refuses a second acceptance of the same signed Receive or Ack.
// It survives restarts: every accepted key is appended to a file and fsynced
// before the operation runs. Expired keys are dropped on load and while the
// node runs. An unterminated last line left by a crash mid-write is dropped on
// load, so a partial record never blocks start-up; corruption anywhere else
// still refuses to start.
type replayCache struct {
	mu   sync.Mutex
	path string
	seen map[string]uint64 // key -> expiry (unix seconds)
	f    *os.File
	// lastPrune is the last time expired keys were swept.
	lastPrune uint64
}

func openReplayCache(dir string, now uint64) (*replayCache, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	c := &replayCache{path: filepath.Join(dir, "replay.log"), seen: map[string]uint64{}}
	if err := c.load(now); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(c.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	c.f = f
	return c, nil
}

func (c *replayCache) load(now uint64) error {
	data, err := os.ReadFile(c.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// A crash mid-write can leave an unterminated last line. It is not an
	// accepted request, so drop it and keep the node starting. Truncate the
	// file too, so the next append does not glue onto the partial line.
	if len(data) > 0 && data[len(data)-1] != '\n' {
		keep := bytes.LastIndexByte(data, '\n') + 1
		if err := os.Truncate(c.path, int64(keep)); err != nil {
			return err
		}
		data = data[:keep]
	}
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) != 2 {
			return fmt.Errorf("queuenode: replay log is corrupt: %q", line)
		}
		exp, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			return fmt.Errorf("queuenode: replay log expiry: %w", err)
		}
		if exp > now {
			c.seen[parts[0]] = exp
		}
	}
	return nil
}

// prune drops keys whose request has expired. It runs while the node is up,
// so memory stays bounded by the unexpired requests, not by history.
// Caller holds c.mu.
func (c *replayCache) prune(now uint64) {
	for k, exp := range c.seen {
		if exp <= now {
			delete(c.seen, k)
		}
	}
	c.lastPrune = now
}

// take records the key if it is new and unexpired, durably, before returning nil.
func (c *replayCache) take(key string, expiresAt, now uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now > c.lastPrune {
		c.prune(now)
	}
	if exp, ok := c.seen[key]; ok && exp > now {
		return ErrReplayed
	}
	if _, err := fmt.Fprintf(c.f, "%s %d\n", key, expiresAt); err != nil {
		return err
	}
	if err := c.f.Sync(); err != nil {
		return err
	}
	c.seen[key] = expiresAt
	return nil
}

func (c *replayCache) close() error {
	if c.f == nil {
		return nil
	}
	return c.f.Close()
}

// replayKey identifies one signed request: the full signed fields, so a
// request cannot be replayed with any of them changed.
func replayKey(req callerauth.Request) string {
	h := sha256.New()
	h.Write(req.Account[:])
	h.Write(req.Provider[:])
	h.Write([]byte(req.Method))
	h.Write([]byte{0})
	var u [8]byte
	putU64(u[:], req.LeaseID)
	h.Write(u[:])
	h.Write(req.Nonce[:])
	putU64(u[:], req.ExpiresAt)
	h.Write(u[:])
	h.Write(req.BodyHash[:])
	return hex.EncodeToString(h.Sum(nil))
}

func putU64(b []byte, v uint64) {
	for i := 0; i < 8; i++ {
		b[i] = byte(v >> (8 * i))
	}
}

// replayRoutes are the operations that consume a signed request: Receive and
// Ack. (Append is idempotent by entry hash, so a replayed Append is stored once.)
var replayRoutes = map[string]bool{MethodReceive: true, MethodAck: true}
