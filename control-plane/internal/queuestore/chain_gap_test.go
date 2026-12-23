package queuestore

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

// QG43: a file missing before an intact last record. The record is valid but no longer
// follows its chain. It must refuse open and stay on disk, never be cut as a torn tail.
func TestIntactLastRecordAfterAMissingFileIsNotErased(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.MaxSegmentBytes = 200
	s, err := Open(cf)
	if err != nil {
		t.Fatal(err)
	}
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	s.Close()
	files, _ := filepath.Glob(filepath.Join(dir, "queue", "*", "*", "*.log"))
	sort.Strings(files)
	if len(files) < 3 {
		t.Fatalf("need three segments, have %d", len(files))
	}
	last := files[len(files)-1]
	before, err := os.Stat(last)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(files[len(files)-2]); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(cf); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("a gap before the last record must refuse open: %v", err)
	}
	after, err := os.Stat(last)
	if err != nil {
		t.Fatalf("the last segment must stay on disk: %v", err)
	}
	if after.Size() != before.Size() {
		t.Fatalf("the intact record was cut: %d bytes before, %d after", before.Size(), after.Size())
	}
}
