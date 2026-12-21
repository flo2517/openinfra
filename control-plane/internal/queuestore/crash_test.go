package queuestore

import (
	"bytes"
	"math/rand"
	"testing"
	"time"
)

// TestCrashAtAnyFileOperationKeepsAckedEntries runs the store on memFS, crashes
// it at random file-operation boundaries, applies the power-loss model, then
// reopens. Every entry whose Append returned nil must survive, byte-identical.
// The store keeps appending across rounds, so recovery is exercised repeatedly.
func TestCrashAtAnyFileOperationKeepsAckedEntries(t *testing.T) {
	m := newMemFS()
	restore := useFS(m)
	defer restore()
	rng := rand.New(rand.NewSource(99))
	cf := func() Config {
		return Config{Enabled: true, Dir: "/q", MaxSegmentBytes: 2048,
			Now: (&clock{time.Unix(1_000_000, 0)}).now}
	}

	var acked uint64
	crashes := 0
	for round := 0; round < 300; round++ {
		crashed := appendRound(t, m, rng, cf(), &acked)
		if crashed {
			crashes++
			m.Crash(rng)
		}
		m.budget = -1
		s, err := Open(cf())
		if err != nil {
			t.Fatalf("round %d: reopen after crash: %v", round, err)
		}
		tip := s.Tip(queueID, producer())
		if tip < acked {
			s.Close()
			t.Fatalf("round %d: tip %d below last ack %d: an acknowledged entry was lost", round, tip, acked)
		}
		es, cts, _ := seq(t, 1, int(tip), [32]byte{})
		for i := uint64(1); i <= acked; i++ {
			got, err := s.Get(queueID, producer(), i)
			if err != nil {
				s.Close()
				t.Fatalf("round %d: acked seq %d missing: %v", round, i, err)
			}
			if !bytes.Equal(got.Ciphertext, cts[i-1]) || got.Entry.Sequence != es[i-1].Sequence {
				s.Close()
				t.Fatalf("round %d: acked seq %d differs after crash", round, i)
			}
		}
		s.Close()
	}
	if crashes < 150 {
		t.Fatalf("only %d crashes happened; the test did not exercise recovery", crashes)
	}
	t.Logf("crashes: %d over 300 rounds; last acked %d", crashes, acked)
}

// appendRound opens the store and appends until it finishes or a crash
// panics. It reports whether a crash happened. Each acknowledged Append
// advances *acked.
func appendRound(t *testing.T, m *memFS, rng *rand.Rand, c Config, acked *uint64) (crashed bool) {
	t.Helper()
	m.budget = -1
	if rng.Intn(4) != 0 {
		m.budget = rng.Intn(60)
	}
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(crashSignal); !ok {
				panic(r)
			}
			crashed = true
		}
	}()
	s, err := Open(c)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	tip := s.Tip(queueID, producer())
	es, cts, sigs := seq(t, 1, int(tip)+30, [32]byte{})
	for i := int(tip); i < len(es); i++ {
		if err := s.Append(es[i], sigs[i], cts[i]); err != nil {
			t.Fatalf("append %d: %v", es[i].Sequence, err)
		}
		*acked = es[i].Sequence
	}
	s.Close()
	return false
}
