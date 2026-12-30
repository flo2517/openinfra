package queuenode

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/openinfra/network/internal/queuestore"
)

// Repair policy (QG84, QG90): a round asks for at most RepairRoundEntries sequences, each peer is
// given RepairPeerTimeout per call, and a chain that keeps failing stops after RepairMaxAttempts.
const (
	RepairRoundEntries   = 64
	RepairPeerTimeout    = 5 * time.Second
	RepairMaxAttempts    = 10
	repairBackoffFloor   = time.Second
	repairBackoffCeiling = time.Minute
)

// chainRef names one producer's chain on one queue.
type chainRef struct {
	queue    string
	producer [32]byte
}

// behindChain is a chain this replica has been refused on because it skipped the tip.
type behindChain struct {
	queueID  []byte
	producer [32]byte
	target   uint64 // the highest sequence seen in a refused append
	attempts int
	next     time.Time
	// open marks a walk started at start-up with no refused append behind it (QG107): it runs until a
	// round ends with not held, not at the tip it was started from.
	open bool
}

// AutoRepair repairs the chains this replica is behind on, by itself (QG56). It never repeats a
// fork: a fork is reported once, both entries stay on disk, and the chain is left alone.
type AutoRepair struct {
	// Repairer builds the repairer for one chain: its peers, its present-key reader and its head.
	Repairer func(queueID []byte, producer [32]byte) (*Repairer, error)
	// Store is the replica's store, read for the tip.
	Store *queuestore.Store
	// Log receives progress and the fork report.
	Log func(format string, args ...any)
	// Now is injected for tests.
	Now func() time.Time

	mu     sync.Mutex
	behind map[chainRef]*behindChain
	forked map[chainRef]bool
}

// Note records that an append for chain was refused because this replica is behind, up to seq.
func (a *AutoRepair) Note(queueID []byte, producer [32]byte, seq uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.behind == nil {
		a.behind = map[chainRef]*behindChain{}
		a.forked = map[chainRef]bool{}
	}
	k := chainRef{queue: string(queueID), producer: producer}
	if a.forked[k] {
		return
	}
	b := a.behind[k]
	if b == nil {
		b = &behindChain{queueID: append([]byte(nil), queueID...), producer: producer, next: a.now()}
		a.behind[k] = b
	}
	if seq > b.target {
		b.target = seq
	}
}

func (a *AutoRepair) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *AutoRepair) logf(format string, args ...any) {
	if a.Log != nil {
		a.Log(format, args...)
	}
}

// NoteOpen starts a repair walk for chain from this replica's tip, without a refused append (QG107). The
// walk continues past each round's end, one round at a time, until a sequence no quorum holds ends it.
func (a *AutoRepair) NoteOpen(queueID []byte, producer [32]byte, seq uint64) {
	a.Note(queueID, producer, seq)
	a.mu.Lock()
	defer a.mu.Unlock()
	if b := a.behind[chainRef{queue: string(queueID), producer: producer}]; b != nil {
		b.open = true
	}
}

// NoteBehind records that a quorum holds the entry after a replica's tip. The repair then walks the chain
// from there in rounds of RepairRoundEntries until a sequence nobody holds (QG135): one probe is enough to
// catch up a long gap, not one entry per period.
func (a *AutoRepair) NoteBehind(queueID []byte, producer [32]byte, tip uint64) {
	a.NoteOpen(queueID, producer, tip+RepairRoundEntries)
}

// Pending reports how many chains are waiting for a repair.
// Tracking says whether the chain is already being repaired or is forked, so a behind check need not probe it.
func (a *AutoRepair) Tracking(queueID []byte, producer [32]byte) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	k := chainRef{queue: string(queueID), producer: producer}
	return a.behind[k] != nil || a.forked[k]
}

func (a *AutoRepair) Pending() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.behind)
}

// Step runs one repair round for every chain that is due. It returns when none is due or ctx ends.
func (a *AutoRepair) Step(ctx context.Context) {
	a.mu.Lock()
	var due []*behindChain
	now := a.now()
	for _, b := range a.behind {
		if !now.Before(b.next) {
			due = append(due, b)
		}
	}
	a.mu.Unlock()
	for _, b := range due {
		if ctx.Err() != nil {
			return
		}
		a.repairOne(ctx, b)
	}
}

func (a *AutoRepair) repairOne(ctx context.Context, b *behindChain) {
	k := chainRef{queue: string(b.queueID), producer: b.producer}
	// QG97: the target is read under the lock, since Note may raise it at any moment.
	a.mu.Lock()
	want := b.target
	a.mu.Unlock()
	tip := a.Store.Tip(b.queueID, b.producer)
	if tip >= want {
		a.finish(k, b, want)
		return
	}
	// The round starts at the tip itself, so a conflict on the last entry held is seen as a fork.
	// A conflict further back is found when that sequence is repaired or appended, not by a sweep.
	from := tip
	if from == 0 {
		from = 1
	}
	to := tip + RepairRoundEntries
	if to > want {
		to = want
	}
	r, err := a.Repairer(b.queueID, b.producer)
	if err == nil {
		rctx, cancel := context.WithTimeout(ctx, RepairPeerTimeout*time.Duration(RepairRoundEntries))
		// The round's top is found by a galloping search over quorum answers, then the range is
		// repaired down to it. A top at the tip means no quorum holds tip+1: the chain is caught up here.
		var top uint64
		top, err = r.FindTop(rctx, b.queueID, b.producer, tip, to)
		if err == nil && top == tip {
			err = fmt.Errorf("%w (caught up at %d)", ErrNotHeld, tip)
		}
		if err == nil {
			to = top
			_, err = r.RepairRange(rctx, b.queueID, b.producer, from, top)
		}
		cancel()
	}
	var fork ErrRepairFork
	switch {
	case err == nil:
		a.logf("queue repair: %d to %d checked", from, to)
		if a.Store.Tip(b.queueID, b.producer) >= want {
			if b.open {
				// QG107: a start-up walk asks for the next round past the tip, until not held ends it.
				a.mu.Lock()
				b.target = a.Store.Tip(b.queueID, b.producer) + RepairRoundEntries
				b.next = a.now()
				a.mu.Unlock()
				return
			}
			a.finish(k, b, want)
			return
		}
		a.mu.Lock()
		b.attempts = 0
		b.next = a.now()
		a.mu.Unlock()
	case errors.As(err, &fork):
		// QG84-style rule: a fork is final for this chain. Both entries are on disk; nothing is chosen.
		a.mu.Lock()
		a.forked[k] = true
		delete(a.behind, k)
		a.mu.Unlock()
		a.logf("queue repair: FORK at sequence %d. Local entry %x, signature %x. Quorum entry %x, signature %x. Both kept on disk; the repair stops here and does not choose.",
			fork.Sequence, fork.LocalHash, fork.LocalSignature, fork.QuorumHash, fork.QuorumSignature)
	case errors.Is(err, ErrRepairGap):
		// A sequence after the tip is held by no quorum while a later one is held. The gap is reported
		// and the chain is dropped; nothing is skipped.
		a.mu.Lock()
		delete(a.behind, k)
		a.mu.Unlock()
		a.logf("queue repair: stopped at sequence %d, removed by retention at the peers while later entries remain: %v", from, err)
	case errors.Is(err, ErrNotHeld):
		// QG84: no quorum holds the sequence. Retrying cannot change that, so the chain is dropped and reported.
		a.mu.Lock()
		open := b.open
		delete(a.behind, k)
		a.mu.Unlock()
		if open {
			// A start-up walk asks past the chain's end on purpose; the first sequence nobody holds is the end.
			a.logf("queue repair: reached the end of the chain at sequence %d (no quorum holds it yet)", from)
			return
		}
		a.logf("queue repair: stopped at sequence %d, no quorum holds it (removed by retention or never stored): %v", from, err)
	default:
		a.mu.Lock()
		// QG108: an attempt is counted only when the tip did not move. A round that stored entries and then
		// failed is progress, not a failed attempt.
		if a.Store.Tip(b.queueID, b.producer) > tip {
			b.attempts = 0
		} else {
			b.attempts++
		}
		if b.attempts >= RepairMaxAttempts {
			delete(a.behind, k)
			a.mu.Unlock()
			a.logf("queue repair: giving up on sequence %d after %d attempts: %v", from, RepairMaxAttempts, err)
			return
		}
		b.next = a.now().Add(backoff(b.attempts))
		a.mu.Unlock()
		a.logf("queue repair: sequence %d not yet repaired (attempt %d): %v", from, b.attempts, err)
	}
}

// finish ends a round that reached want. If Note raised the target meanwhile, the chain stays
// queued: a behind signal that arrived during the round is never dropped (QG97).
func (a *AutoRepair) finish(k chainRef, b *behindChain, want uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if b.target > want {
		b.next = a.now()
		return
	}
	delete(a.behind, k)
}

// backoff doubles from repairBackoffFloor up to repairBackoffCeiling.
func backoff(attempt int) time.Duration {
	d := repairBackoffFloor
	for i := 1; i < attempt && d < repairBackoffCeiling; i++ {
		d *= 2
	}
	if d > repairBackoffCeiling {
		d = repairBackoffCeiling
	}
	return d
}

// ChainID names one producer's chain on one queue.
type ChainID struct {
	QueueID  []byte
	Producer [32]byte
}
