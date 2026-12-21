package queuestore

import (
	"bufio"
	"bytes"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Dropped unsynced tail (coordinator item 1, part 2, approximation).
//
// A real power loss drops writes the kernel had not flushed. This store cannot
// be given a fault-injecting file layer without a refactor of about twenty call
// sites, so this test does the closest thing without one: the child prints the
// size of the newest segment after each acknowledged append. After SIGKILL the
// parent truncates that segment back to a random size between the last
// acknowledged size and the size at kill time. That is exactly the set of bytes
// an unsynced write could lose. Every acknowledged entry must survive.
//
// Not proven by this test: lost directory entries (creating a segment file
// without a directory fsync), reordering of writes within the kernel, and
// partial sector writes. Those need the file-layer seam.
const tailChildEnv = "QUEUESTORE_DROPTAIL_DIR"

// newestSegment returns the path and size of the most recent segment file.
func newestSegment(t *testing.T, dir string) (string, int64) {
	t.Helper()
	var newest string
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".log") && filepath.Base(p) != "leases.log" {
			if p > newest {
				newest = p
			}
		}
		return nil
	})
	if newest == "" {
		return "", 0
	}
	fi, err := os.Stat(newest)
	if err != nil {
		t.Fatal(err)
	}
	return newest, fi.Size()
}

func TestDropTailChild(t *testing.T) {
	dir := os.Getenv(tailChildEnv)
	if dir == "" {
		t.Skip("child helper for TestDroppedUnsyncedTailKeepsAcked")
	}
	c := &clock{time.Unix(1_000_000, 0)}
	s, err := Open(cfg(dir, c))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tip := s.Tip(queueID, producer())
	total := int(tip) + 400
	es, cts, sigs := seq(t, 1, total, [32]byte{})
	for i := int(tip); i < total; i++ {
		if err := s.Append(es[i], sigs[i], cts[i]); err != nil {
			t.Fatalf("append %d: %v", es[i].Sequence, err)
		}
		path, size := newestSegment(t, dir)
		fmt.Printf("ack %d %s %d\n", es[i].Sequence, path, size)
	}
}

func TestDroppedUnsyncedTailKeepsAcked(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns child processes")
	}
	dir := t.TempDir()
	rng := rand.New(rand.NewSource(7))
	var lastAcked uint64
	var lastAckedPath string
	var lastAckedSize int64
	dropped := 0
	for r := 0; r < 20; r++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestDropTailChild$")
		cmd.Env = append(os.Environ(), tailChildEnv+"="+dir)
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		target := lastAcked + uint64(rng.Intn(40)+1)
		var acked uint64
		sc := bufio.NewScanner(out)
		for acked < target && sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) == 4 && f[0] == "ack" {
				n, err := strconv.ParseUint(f[1], 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				acked = n
				lastAckedPath = f[2]
				lastAckedSize, _ = strconv.ParseInt(f[3], 10, 64)
			}
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if acked > lastAcked {
			lastAcked = acked
		}

		// Drop a random unsynced tail, but only from the segment that held the
		// last acknowledged bytes. If the segment rolled over, the acked bytes are
		// all in sealed, synced files, so there is nothing unsynced to drop.
		path, size := newestSegment(t, dir)
		if path == lastAckedPath && size > lastAckedSize {
			keep := lastAckedSize + rng.Int63n(size-lastAckedSize+1)
			if err := os.Truncate(path, keep); err != nil {
				t.Fatal(err)
			}
			if keep < size {
				dropped++
			}
		}

		c := &clock{time.Unix(1_000_000, 0)}
		s, err := Open(cfg(dir, c))
		if err != nil {
			t.Fatalf("round %d: reopen after dropped tail: %v", r, err)
		}
		tip := s.Tip(queueID, producer())
		if tip < lastAcked {
			s.Close()
			t.Fatalf("round %d: tip %d below last ack %d: acknowledged entry lost", r, tip, lastAcked)
		}
		es, cts, _ := seq(t, 1, int(tip), [32]byte{})
		for i := uint64(1); i <= lastAcked; i++ {
			got, err := s.Get(queueID, producer(), i)
			if err != nil {
				s.Close()
				t.Fatalf("round %d: acked seq %d missing: %v", r, i, err)
			}
			if !bytes.Equal(got.Ciphertext, cts[i-1]) || got.Entry.Sequence != es[i-1].Sequence {
				s.Close()
				t.Fatalf("round %d: acked seq %d differs", r, i)
			}
		}
		s.Close()
		// Resume from the surviving tip; the next round's acks start fresh bytes.
		lastAcked = min(lastAcked, tip)
		lastAckedPath = ""
		lastAckedSize = 0
	}
	t.Logf("rounds with a dropped unsynced tail: %d of 20", dropped)
}
