package queuestore

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queueentry"
)

// bigChain builds n entries of body bytes for one producer, chained from the start.
func bigChain(t *testing.T, pk [32]byte, n int, body int) ([]queueentry.Entry, [][]byte, [][]byte) {
	t.Helper()
	var es []queueentry.Entry
	var cts, sigs [][]byte
	var prev [32]byte
	for i := 0; i < n; i++ {
		ct := make([]byte, body)
		ct[0] = byte(i)
		e := queueentry.Entry{QueueID: queueID, ProducerKey: pk, Sequence: uint64(i + 1), PrevEntryHash: prev,
			Group: []byte("g"), PayloadHash: sha256.Sum256(ct), CiphertextHash: sha256.Sum256(ct), Deadline: 5000}
		es = append(es, e)
		cts = append(cts, ct)
		sigs = append(sigs, []byte("sig"))
		prev, _ = queueentry.EntryHash(e)
	}
	return es, cts, sigs
}

// Several producers, each keeping its newest segment: a queue sized for them (producers + 2 entries) takes
// new entries again after its acked entries pass retention (QG158). Each body is 240 KiB, the largest kind.
func TestAFullQueueWithSeveralProducersTakesEntriesAgain(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.Retention = 24 * time.Hour
	con := [32]byte{21}
	cf.Consumers = func([]byte) [][32]byte { return [][32]byte{con} }
	cf.BlockHeight = func() uint64 { return 100 }
	s, _ := Open(cf)
	defer s.Close()
	const producers = 3
	const body = 240 << 10
	limit := int64((producers + 2) * (256<<10 + 16<<10))
	s.SetQueueLimit(queueID, limit)
	s.SetQueueProducers(queueID, producers)
	var pks [][32]byte
	var chains [][]queueentry.Entry
	var cts, sigs [][][]byte
	for p := 0; p < producers; p++ {
		pk := [32]byte{byte(40 + p)}
		es, c2, s2 := bigChain(t, pk, 20, body)
		pks = append(pks, pk)
		chains = append(chains, es)
		cts = append(cts, c2)
		sigs = append(sigs, s2)
	}
	next := make([]int, producers)
	refused := false
	for round := 0; round < 20 && !refused; round++ {
		for p := 0; p < producers; p++ {
			if err := s.Append(chains[p][next[p]], sigs[p][next[p]], cts[p][next[p]]); err != nil {
				if !errors.Is(err, ErrResourceExhausted) {
					t.Fatalf("append: %v", err)
				}
				refused = true
				break
			}
			next[p]++
		}
	}
	if !refused {
		t.Fatal("setup: the queue never filled")
	}
	for p := 0; p < producers; p++ {
		for i := 0; i < next[p]; i++ {
			got, err := s.Receive(queueID, pks[p], con, 10, 3)
			if err != nil {
				t.Fatal(err)
			}
			h, err := queueentry.EntryHash(got.Entry)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.AckVerified(queueID, pks[p], con, got.Entry.Sequence, h); err != nil {
				t.Fatal(err)
			}
		}
	}
	c.t = c.t.Add(48 * time.Hour)
	if _, err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	p, i := 0, next[0]
	if err := s.Append(chains[p][i], sigs[p][i], cts[p][i]); err != nil {
		t.Fatalf("after the sweep an entry must be accepted: %v", err)
	}
}
