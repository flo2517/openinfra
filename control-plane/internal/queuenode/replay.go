package queuenode

import (
	"bufio"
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
// before the operation runs, and entries past their expiry are dropped on load.
type replayCache struct {
	mu   sync.Mutex
	path string
	seen map[string]uint64 // key -> expiry (unix seconds)
	f    *os.File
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
	f, err := os.Open(c.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.Fields(sc.Text())
		if len(parts) != 2 {
			return fmt.Errorf("queuenode: replay log is corrupt: %q", sc.Text())
		}
		exp, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			return fmt.Errorf("queuenode: replay log expiry: %w", err)
		}
		if exp > now {
			c.seen[parts[0]] = exp
		}
	}
	return sc.Err()
}

// take records the key if it is new and unexpired, durably, before returning nil.
func (c *replayCache) take(key string, expiresAt, now uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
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
