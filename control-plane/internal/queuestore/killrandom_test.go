package queuestore

import (
	"bufio"
	"bytes"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Random SIGKILL rounds (coordinator item 1, part 1). Each round starts a child
// that resumes from the store's current tip and appends, printing "ack N" only
// after Append returns nil. The parent kills it with SIGKILL after a random
// number of acks, reopens the store, and checks that every acknowledged entry
// from every round is still present and byte-identical. An entry appended but
// not yet acknowledged may or may not survive: that is allowed.
//
// This proves a process crash loses no acknowledged entry. It says nothing
// about power loss: the page cache is not dropped by SIGKILL. See
// TestDroppedUnsyncedWritesAreRefused for the fsync-ordering check.
const childRandomEnv = "QUEUESTORE_KILLRANDOM_DIR"

func TestKillRandomChild(t *testing.T) {
	dir := os.Getenv(childRandomEnv)
	if dir == "" {
		t.Skip("child helper for TestKillRandomPointsKeepAcked")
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
			t.Fatalf("append %d after reopen: %v", es[i].Sequence, err)
		}
		fmt.Printf("ack %d\n", es[i].Sequence)
	}
}

func TestKillRandomPointsKeepAcked(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns child processes")
	}
	dir := t.TempDir()
	rng := rand.New(rand.NewSource(20251221))
	var lastAcked uint64
	rounds := 25
	for r := 0; r < rounds; r++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestKillRandomChild$")
		cmd.Env = append(os.Environ(), childRandomEnv+"="+dir)
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		// Kill after a random number of acks in this round.
		target := lastAcked + uint64(rng.Intn(40)+1)
		var acked uint64
		sc := bufio.NewScanner(out)
		for acked < target && sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) == 2 && f[0] == "ack" {
				n, err := strconv.ParseUint(f[1], 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				acked = n
			}
		}
		if acked < target {
			// The child ended before the kill point: only fine if it finished.
			_ = cmd.Wait()
			if acked < 400 {
				t.Fatalf("round %d: child exited at ack %d before kill point %d", r, acked, target)
			}
		} else {
			// Let the child run a little, so the kill can land between Append and ack.
			time.Sleep(time.Duration(rng.Intn(3)) * time.Millisecond)
			_ = cmd.Process.Kill() // SIGKILL, no cleanup
			_ = cmd.Wait()
		}
		if acked > lastAcked {
			lastAcked = acked
		}

		c := &clock{time.Unix(1_000_000, 0)}
		s, err := Open(cfg(dir, c))
		if err != nil {
			t.Fatalf("round %d: reopen after kill: %v", r, err)
		}
		tip := s.Tip(queueID, producer())
		if tip < lastAcked {
			s.Close()
			t.Fatalf("round %d: tip %d below last ack %d: an acknowledged entry was lost", r, tip, lastAcked)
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
				t.Fatalf("round %d: acked seq %d differs after kill", r, i)
			}
		}
		s.Close()
		t.Logf("round %d: killed after ack %d, tip on reopen %d", r, lastAcked, tip)
		// Next round resumes from the tip, so an unacked entry that survived is kept.
		lastAcked = min(lastAcked, tip)
	}
}
