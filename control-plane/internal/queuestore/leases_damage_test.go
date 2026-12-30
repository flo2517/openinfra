package queuestore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A lease log with damage before its tail must refuse to open: silently
// cutting it would make acknowledged messages deliverable again. Only an
// unfinished last frame (a crash during the write) is cut.

func leaseLogPaths(t *testing.T, dir string) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "queue", "*", "leases.log"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no lease log under %s: %v", dir, err)
	}
	return paths
}

// writeAckedHistory opens a store, delivers and acknowledges two messages,
// and closes it, leaving several lease frames on disk.
func writeAckedHistory(t *testing.T, dir string) {
	t.Helper()
	block := uint64(10)
	s, err := Open(leaseCfg(dir, &block))
	if err != nil {
		t.Fatal(err)
	}
	es, cts, sigs := seq(t, 1, 2, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	for seqNo := uint64(1); seqNo <= 2; seqNo++ {
		if _, err := s.Receive(queueID, producer(), consumer, 100, 5); err != nil {
			t.Fatal(err)
		}
		if err := ackAt(t, s, queueID, producer(), consumer, seqNo); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
}

func TestDamagedLeaseFrameBeforeTheTailRefusesToOpen(t *testing.T) {
	dir := t.TempDir()
	writeAckedHistory(t, dir)
	path := leaseLogPaths(t, dir)[0]
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// One flipped byte inside the first frame's body: the frame is complete,
	// its checksum fails, and frames follow it.
	data[10] ^= 0xFF
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	block := uint64(10)
	if _, err := Open(leaseCfg(dir, &block)); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt for damage before the tail, got %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(data) {
		t.Fatalf("the damaged log was cut: %d bytes became %d", len(data), len(after))
	}
}

func TestUnfinishedLeaseFrameAtTheTailIsCutAndTheRestKept(t *testing.T) {
	dir := t.TempDir()
	writeAckedHistory(t, dir)
	path := leaseLogPaths(t, dir)[0]
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// A crash in the middle of the next frame's write leaves a partial frame.
	torn := append(append([]byte{}, data...), 0, 0, 0, 85, 1, 2, 3)
	if err := os.WriteFile(path, torn, 0o600); err != nil {
		t.Fatal(err)
	}
	block := uint64(10)
	s, err := Open(leaseCfg(dir, &block))
	if err != nil {
		t.Fatalf("an unfinished last frame must be cut, not refused: %v", err)
	}
	defer s.Close()
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(data) {
		t.Fatalf("want the log cut back to %d bytes, got %d", len(data), len(after))
	}
	// Both acknowledgements survived: seq 1 and 2 are never delivered again.
	block = 1000
	if _, err := s.Receive(queueID, producer(), consumer, 100, 5); !errors.Is(err, ErrNotFound) {
		t.Fatalf("acknowledged messages must not be redelivered, got %v", err)
	}
}
