package queuestore

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The child process appends entries and prints "ack N" only after Append
// returns nil. The parent SIGKILLs it mid-stream, then reopens the store.
// Every acked sequence must be present and byte-identical (ADR-071 S1).
// This proves a process crash after fsync loses nothing acknowledged. It
// does not prove power-loss durability, which needs a hardware-level test.
const childEnv = "QUEUESTORE_KILLTEST_DIR"

func TestKillChild(t *testing.T) {
	dir := os.Getenv(childEnv)
	if dir == "" {
		t.Skip("child helper for TestKillAfterAckSurvives")
	}
	c := &clock{time.Unix(1_000_000, 0)}
	s, err := Open(cfg(dir, c))
	if err != nil {
		t.Fatal(err)
	}
	es, cts, sigs := seq(t, 1, 500, [32]byte{})
	for i := range es {
		if err := s.Append(es[i], sigs[i], cts[i]); err != nil {
			t.Fatalf("append %d: %v", es[i].Sequence, err)
		}
		fmt.Printf("ack %d\n", es[i].Sequence)
	}
}

func TestKillAfterAckSurvives(t *testing.T) { // S1, full form
	if testing.Short() {
		t.Skip("spawns a child process")
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestKillChild$")
	cmd.Env = append(os.Environ(), childEnv+"="+dir)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	var acked uint64
	sc := bufio.NewScanner(out)
	for sc.Scan() && acked < 120 {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && f[0] == "ack" {
			n, err := strconv.ParseUint(f[1], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			acked = n
		}
	}
	if acked < 120 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("child stopped at ack %d before the kill point", acked)
	}
	if err := cmd.Process.Kill(); err != nil { // SIGKILL, no cleanup
		t.Fatal(err)
	}
	_ = cmd.Wait()

	c := &clock{time.Unix(1_000_000, 0)}
	s, err := Open(cfg(dir, c))
	if err != nil {
		t.Fatalf("reopen after kill: %v", err)
	}
	defer s.Close()
	tip := s.Tip(queueID, producer())
	if tip < acked {
		t.Fatalf("tip %d is below the last ack %d: an acknowledged entry was lost", tip, acked)
	}
	// Verify every acked record against the deterministic source.
	es, cts, _ := seq(t, 1, int(tip), [32]byte{})
	for i := uint64(1); i <= acked; i++ {
		got, err := s.Get(queueID, producer(), i)
		if err != nil {
			t.Fatalf("acked seq %d missing: %v", i, err)
		}
		if !bytes.Equal(got.Ciphertext, cts[i-1]) || got.Entry.Sequence != es[i-1].Sequence {
			t.Fatalf("acked seq %d differs after kill", i)
		}
	}
	t.Logf("acked %d, tip after kill %d", acked, tip)
}
