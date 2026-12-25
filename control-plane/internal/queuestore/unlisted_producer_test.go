package queuestore

import (
	"encoding/hex"
	"testing"
	"time"
)

// QG162: a producer the policy no longer lists takes no entries, so once its entries are acked and past
// retention its newest segment is freed as well. A listed producer keeps its newest segment, as before.
func TestUnlistedProducerNewestSegmentIsFreedAfterRetention(t *testing.T) {
	for _, listed := range []bool{true, false} {
		dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
		cf := cfg(dir, c)
		cf.MaxSegmentBytes = 200
		cf.Retention = 24 * time.Hour
		con := [32]byte{21}
		cf.Consumers = func([]byte) [][32]byte { return [][32]byte{con} }
		cf.BlockHeight = func() uint64 { return 100 }
		cf.Producers = func([]byte) [][32]byte {
			if listed {
				return [][32]byte{producer()}
			}
			return [][32]byte{{7}}
		}
		s, err := Open(cf)
		if err != nil {
			t.Fatal(err)
		}
		es, cts, sigs := seq(t, 1, 10, [32]byte{})
		appendAll(t, s, es, cts, sigs)
		ackAll(t, s, con)
		c.t = c.t.Add(48 * time.Hour)
		for i := 0; i < 5; i++ {
			if _, err := s.Sweep(); err != nil {
				t.Fatal(err)
			}
		}
		qh := hex.EncodeToString(queueID)
		left := s.queues[qh]
		if listed && left == 0 {
			t.Fatal("a listed producer's newest segment must stay")
		}
		if !listed && left != 0 {
			t.Fatalf("an unlisted producer's chain still holds %d bytes after retention", left)
		}
		s.Close()

		s, err = Open(cf)
		if err != nil {
			t.Fatalf("listed=%v: reopen after freeing: %v", listed, err)
		}
		s.Close()
	}
}
