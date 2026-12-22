// Package queuequorum is the producer side of ADR-070: it sends a signed
// queue entry to R replicas, counts write acknowledgements against W, and
// repairs lagging replicas from the hash chain. It is pure logic over the
// Replica interface. It opens no socket and stores nothing, so it is tested
// against fake nodes and needs no queue node, storage gate or Control Plane.
package queuequorum

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/openinfra/network/internal/queueentry"
)

var (
	// ErrDegradedQuorum is returned when fewer than W replicas acknowledged.
	// It is never reported as success (ADR-060 T2, ADR-070 §2).
	ErrDegradedQuorum = errors.New("degraded-quorum")
	// ErrFork is returned by a replica that already holds a different entry
	// at the same sequence for the same producer (ADR-070 §2).
	ErrFork = errors.New("fork: a different entry exists at this sequence")
	// ErrAlreadyStored is returned by a replica that already holds exactly
	// this entry. It counts as an acknowledgement (idempotent retry).
	ErrAlreadyStored = errors.New("already stored")
)

// Record is one stored message: the signed entry plus the sealed body it
// commits to through CiphertextHash. Repair must copy both, or a replica
// would hold entries it cannot serve.
type Record struct {
	Entry      queueentry.Entry
	Signature  []byte // the producer's signature over the entry
	Ciphertext []byte
}

// Replica is one queue node as the producer sees it.
type Replica interface {
	ID() string
	// Append stores the record if it extends the replica's chain. It returns
	// nil on a new write, ErrAlreadyStored on an identical retry, ErrFork on a
	// conflicting entry at the same sequence, or any transport error.
	Append(ctx context.Context, r Record) error
	// Tip returns the highest stored sequence for the chain (0 if none).
	Tip(ctx context.Context, queueID []byte, producer [32]byte) (uint64, error)
	// Fetch returns the stored records for the chain, in sequence order, from
	// sequence 1.
	Fetch(ctx context.Context, queueID []byte, producer [32]byte) ([]Record, error)
}

// Producer writes to R replicas with write quorum W.
type Producer struct {
	Replicas []Replica
	W        int
}

// NewProducer checks ADR-060 Q6's floor: three replicas minimum, and
// 1 <= W <= R.
func NewProducer(replicas []Replica, w int) (*Producer, error) {
	r := len(replicas)
	if r < 3 {
		return nil, fmt.Errorf("a queue needs at least 3 replicas, got %d", r)
	}
	if w < 1 || w > r {
		return nil, fmt.Errorf("write quorum %d must be between 1 and %d", w, r)
	}
	return &Producer{Replicas: replicas, W: w}, nil
}

// Result reports which replicas acknowledged an append.
type Result struct {
	Acked  []string
	Forked []string // replicas holding a different entry at this sequence: alert on these
	Failed map[string]error
}

// Append sends the entry to every replica in parallel. It returns nil only
// when at least W replicas acknowledged (new write or identical retry).
// Otherwise it returns ErrDegradedQuorum wrapped with the per-replica errors,
// and the caller must not treat the message as durable.
//
// Contract for the caller (ADR-070 §2):
//   - nil means at least W replicas hold this exact entry. Only then is the
//     message durable.
//   - ErrDegradedQuorum means fewer than W did. The message is not durable.
//     The caller retries the SAME sequence with IDENTICAL bytes and must not
//     advance to the next sequence. An identical retry is counted as an ack
//     (ErrAlreadyStored), so a retry can complete a quorum that a first
//     attempt only partly reached.
//   - Forked lists replicas that hold a different entry at this sequence. That
//     means the producer signed two entries for one sequence. Alert on it.
//
// The ciphertext must hash to e.CiphertextHash. A mismatch is refused before
// any replica is contacted, so replicas can never split on the bytes.
func (p *Producer) Append(ctx context.Context, e queueentry.Entry, signature, ciphertext []byte) (Result, error) {
	if err := e.Validate(); err != nil {
		return Result{}, err
	}
	if sha256.Sum256(ciphertext) != e.CiphertextHash {
		return Result{}, errors.New("ciphertext does not match ciphertext_hash; nothing was sent")
	}
	rec := Record{Entry: e, Signature: signature, Ciphertext: ciphertext}
	type outcome struct {
		id  string
		err error
	}
	out := make(chan outcome, len(p.Replicas))
	var wg sync.WaitGroup
	for _, rep := range p.Replicas {
		wg.Add(1)
		go func(rep Replica) {
			defer wg.Done()
			err := rep.Append(ctx, rec)
			if errors.Is(err, ErrAlreadyStored) {
				err = nil
			}
			out <- outcome{rep.ID(), err}
		}(rep)
	}
	wg.Wait()
	close(out)

	res := Result{Failed: map[string]error{}}
	for o := range out {
		switch {
		case o.err == nil:
			res.Acked = append(res.Acked, o.id)
		case errors.Is(o.err, ErrFork):
			res.Forked = append(res.Forked, o.id)
		default:
			res.Failed[o.id] = o.err
		}
	}
	sort.Strings(res.Acked)
	sort.Strings(res.Forked)
	if len(res.Acked) >= p.W {
		return res, nil
	}
	return res, fmt.Errorf("%w: %d of %d acknowledged, need %d: %v", ErrDegradedQuorum, len(res.Acked), len(p.Replicas), p.W, res.Failed)
}

// RepairReport lists what Repair did.
type RepairReport struct {
	Tip      uint64
	Repaired map[string]int // replica id -> entries copied
	Skipped  map[string]error
}

// Repair brings every reachable replica up to the longest verified chain
// for one producer. It takes the replica with the highest tip, fetches its
// chain, verifies the whole run with queueentry.VerifyProducerChain, and
// copies each missing entry to the replicas behind it. A run that fails
// verification is never copied. The producer need not be online.
func (p *Producer) Repair(ctx context.Context, queueID []byte, producer [32]byte) (RepairReport, error) {
	rep := RepairReport{Repaired: map[string]int{}, Skipped: map[string]error{}}
	type tipped struct {
		r   Replica
		tip uint64
	}
	var tips []tipped
	for _, r := range p.Replicas {
		t, err := r.Tip(ctx, queueID, producer)
		if err != nil {
			rep.Skipped[r.ID()] = err
			continue
		}
		tips = append(tips, tipped{r, t})
	}
	if len(tips) == 0 {
		return rep, errors.New("no replica reachable for repair")
	}
	best := tips[0]
	for _, t := range tips[1:] {
		if t.tip > best.tip {
			best = t
		}
	}
	rep.Tip = best.tip
	if best.tip == 0 {
		return rep, nil
	}
	run, err := best.r.Fetch(ctx, queueID, producer)
	if err != nil {
		return rep, fmt.Errorf("fetch from %s: %w", best.r.ID(), err)
	}
	entries := make([]queueentry.Entry, len(run))
	for i, r := range run {
		entries[i] = r.Entry
	}
	if err := queueentry.VerifyProducerChain(entries); err != nil {
		return rep, fmt.Errorf("run from %s failed verification, not copied: %w", best.r.ID(), err)
	}
	if uint64(len(run)) != best.tip {
		return rep, fmt.Errorf("run from %s has %d records, tip says %d", best.r.ID(), len(run), best.tip)
	}
	for _, t := range tips {
		if t.tip >= best.tip {
			continue
		}
		for _, r := range run[t.tip:] {
			if err := t.r.Append(ctx, r); err != nil && !errors.Is(err, ErrAlreadyStored) {
				rep.Skipped[t.r.ID()] = err
				break
			}
			rep.Repaired[t.r.ID()]++
		}
	}
	return rep, nil
}

// SameEntry reports whether two entries are identical in every committed
// field. Replicas use it to tell an idempotent retry from a fork.
func SameEntry(a, b queueentry.Entry) bool {
	ha, errA := queueentry.EntryHash(a)
	hb, errB := queueentry.EntryHash(b)
	return errA == nil && errB == nil && ha == hb && bytes.Equal(a.QueueID, b.QueueID)
}
