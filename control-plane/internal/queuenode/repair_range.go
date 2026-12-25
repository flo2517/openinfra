package queuenode

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuestore"
)

// ErrRepairGap reports that the sequence after this replica's tip is held by no quorum while a later one is held:
// the entries were removed by retention at the peers. It is reported; nothing is skipped.
var ErrRepairGap = errors.New("repair: the sequence after this replica's tip is held by no quorum, but a later one is: removed by retention at the peers; not skipped")

// ErrRepairUndecided reports that a probe got neither W holds nor W not-held answers, so the top of the chain is not
// known and the round must not conclude that the replica is up to date.
var ErrRepairUndecided = errors.New("repair: no quorum answered for the top of the chain; not concluded up to date")

// RepairLowerTries bounds how often a round moves its top down when the quorum does not agree on it.
const RepairLowerTries = 8

// RepairProbeBudget bounds the probes one round may send. Each probe asks every peer once.
const RepairProbeBudget = 32

type probeVerdict int

const (
	probeUnknown probeVerdict = iota // neither W holds nor W not-held answers
	probeHeld                        // at least W verified peers hold this sequence
	probeAbsent                      // at least W peers answered that they do not hold it
	probeGone                        // W peers do not hold it, and one says it was removed by retention
)

// settledHead reads the own finalized height after the answers, and waits for it to reach the height the answers
// name (at most RepairHeadWait). It is the one wait both the probe and the body fetch use.
func (r *Repairer) settledHead(ctx context.Context, answers []queuestore.RepairAnswer) (uint64, error) {
	head, err := r.Head()
	if err != nil {
		return 0, fmt.Errorf("repair: finalized height: %w", err)
	}
	target := waitTarget(answers, r.W, head)
	for deadline := time.Now().Add(RepairHeadWait); head+queuestore.RepairAheadBlocks < target && time.Now().Before(deadline); {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
		if head, err = r.Head(); err != nil {
			return 0, fmt.Errorf("repair: finalized height: %w", err)
		}
	}
	return head, nil
}

// probe asks every peer for its answer to one sequence, under a fresh challenge. It reads no body. An answer
// counts only when its certificate verifies (verifyAnswer) and its signature covers this challenge and sequence
// (CheckRepairAnswer, with the height read after the answers). "Held" needs W distinct providers that vote for
// the same entry hash, so one lying replica that claims everything adds no vote. "Not held" needs W peers
// that answer so; if one of them says the sequence was removed by retention, the verdict is gone, a gap.
func (r *Repairer) probe(ctx context.Context, queueID []byte, producer [32]byte, seq uint64) (probeVerdict, error) {
	challenge, err := r.Book.Issue()
	if err != nil {
		return probeUnknown, err
	}
	q := RepairQuery{QueueID: queueID, Producer: producer, Sequence: seq, Challenge: challenge,
		ReplicaSet: r.ReplicaSet, Certificate: r.CallerCert}
	type reply struct {
		a       queuestore.RepairAnswer
		found   bool
		err     error
		member  queuestore.ReplicaRef
		checked bool
	}
	replies := make([]reply, len(r.Peers))
	var wg sync.WaitGroup
	for i, p := range r.Peers {
		if r.slow[p.Name()] {
			replies[i] = reply{err: errSkipped}
			continue
		}
		wg.Add(1)
		go func(i int, p RepairPeer) {
			defer wg.Done()
			pctx, cancel := context.WithTimeout(ctx, RepairPeerTimeout)
			defer cancel()
			a, found, err := p.Answer(pctx, q)
			replies[i] = reply{a: a, found: found, err: err}
		}(i, p)
	}
	wg.Wait()
	// The answers that count as "held" are verified before the height is read, so the height waits for the
	// answers that matter and no more.
	var held []queuestore.RepairAnswer
	for i, p := range r.Peers {
		rp := &replies[i]
		if errors.Is(rp.err, context.DeadlineExceeded) || status.Code(rp.err) == codes.DeadlineExceeded {
			if r.slow == nil {
				r.slow = map[string]bool{}
			}
			r.slow[p.Name()] = true
		}
		if rp.err != nil || !rp.found {
			continue
		}
		member, err := r.verifyAnswer(rp.a, p.Provider())
		if err != nil {
			continue
		}
		rp.member, rp.checked = member, true
		held = append(held, rp.a)
	}
	absent, gone := 0, false
	for _, rp := range replies {
		if rp.err == nil && !rp.found {
			absent++
			if rp.a.Expired {
				gone = true
			}
		}
	}
	head := uint64(0)
	if len(held) > 0 {
		if head, err = r.settledHead(ctx, held); err != nil {
			return probeUnknown, err
		}
	}
	type votes struct {
		keys, providers map[[32]byte]bool
	}
	byHash := map[[32]byte]*votes{}
	for _, rp := range replies {
		if !rp.checked {
			continue
		}
		check := queuestore.RepairCheck{Genesis: r.Genesis, Self: r.Self, QueueID: queueID, Producer: producer,
			Challenge: challenge, Sequence: seq, Head: head, ReplicaSet: []queuestore.ReplicaRef{rp.member}, W: r.W}
		if err := queuestore.CheckRepairAnswer(check, rp.a); err != nil {
			continue
		}
		v := byHash[rp.a.EntryHash]
		if v == nil {
			v = &votes{keys: map[[32]byte]bool{}, providers: map[[32]byte]bool{}}
			byHash[rp.a.EntryHash] = v
		}
		if v.keys[rp.a.Key] || v.providers[rp.a.Provider] {
			continue
		}
		v.keys[rp.a.Key] = true
		v.providers[rp.a.Provider] = true
	}
	for _, v := range byHash {
		if len(v.providers) >= r.W {
			return probeHeld, nil
		}
	}
	if absent >= r.W {
		if gone {
			return probeGone, nil
		}
		return probeAbsent, nil
	}
	return probeUnknown, nil
}

// FindTop finds the top of the chain for one round, at most `far` (the round's cap or the raised target).
//
// The far end is probed first: if a quorum holds it, the round goes to it. Otherwise the search gallops up from
// tip+1 and binary-searches the last held sequence before the first one not held. When tip+1 is not held, the
// doublings are probed: a later held one is the top, and the range decides whether there is a gap. A
// removed tip+1 with nothing held above it is a gap, never the end of the chain. The chain is caught up only
// when tip+1 and the far end are both answered "not held" by W peers and none of them says removed.
func (r *Repairer) FindTop(ctx context.Context, queueID []byte, producer [32]byte, tip, far uint64) (uint64, error) {
	if far <= tip {
		return tip, nil
	}
	n := 0
	probeAt := func(seq uint64) (probeVerdict, error) {
		n++
		if n > RepairProbeBudget {
			return probeUnknown, fmt.Errorf("%w: more than %d probes in one round", ErrRepairUndecided, RepairProbeBudget)
		}
		return r.probe(ctx, queueID, producer, seq)
	}
	farV, err := probeAt(far)
	if err != nil {
		return tip, err
	}
	if farV == probeHeld {
		return far, nil
	}
	nextV, err := probeAt(tip + 1)
	if err != nil {
		return tip, err
	}
	if nextV != probeHeld {
		// tip+1 is not held: a later held sequence is the top, and the range decides whether there is a gap.
		for off := uint64(2); tip+off < far; off *= 2 {
			v, err := probeAt(tip + off)
			if err != nil {
				return tip, err
			}
			if v == probeHeld {
				return tip + off, nil
			}
		}
		if nextV == probeGone {
			return tip, fmt.Errorf("%w (sequence %d)", ErrRepairGap, tip+1)
		}
		// An honest node that has swept far has swept tip+1 too, so the word at tip+1 is enough.
		if nextV == probeAbsent && farV != probeUnknown {
			return tip, nil
		}
		return tip, ErrRepairUndecided
	}
	lo, hi := tip+1, far
	for off := uint64(2); tip+off < far; off *= 2 {
		seq := tip + off
		v, err := probeAt(seq)
		if err != nil {
			return lo, err
		}
		if v != probeHeld {
			hi = seq
			break
		}
		lo = seq
	}
	for hi-lo > 1 {
		mid := lo + (hi-lo)/2
		v, err := probeAt(mid)
		if err != nil {
			return lo, err
		}
		if v == probeHeld {
			lo = mid
		} else {
			hi = mid
		}
	}
	return lo, nil
}

// RepairRange takes the entries from `from` to `to` (inclusive). A quorum is asked for the sequence `to` only, and
// the entries below it come from one peer at a time. Every entry must link by its hash chain down from the agreed
// top, carry its producer's signature and match its ciphertext hash. Nothing is written until the whole range has
// passed, so a peer that gives a bad or short range costs one try and the next peer is asked.
func (r *Repairer) RepairRange(ctx context.Context, queueID []byte, producer [32]byte, from, to uint64) (RepairReport, error) {
	rep := RepairReport{From: from, To: to}
	if from == 0 || to < from {
		return rep, errors.New("repair: range must start at 1 or later and end at or after its start")
	}
	// The entry at the own tip is checked for a fork with a quorum read of its own, as Repair does.
	if tip := r.Store.Tip(queueID, producer); from <= tip {
		_, err := r.Repair(ctx, queueID, producer, from, from)
		// The peers swept the own tip: the range goes on from the next sequence, which must chain to it (QG165).
		if err != nil && !(from == tip && errors.Is(err, ErrNotHeld)) {
			return rep, err
		}
		from++
	}
	if from > to {
		return rep, nil
	}
	// A top the quorum does not agree on is not the end of the repair: the range goes lower, by steps that
	// double, for at most RepairLowerTries tries.
	cut, step := to, uint64(1)
	var top queuestore.AcceptedRepair
	var err error
	for tries := 1; ; tries++ {
		top, err = r.fetch(ctx, queueID, producer, cut)
		if err == nil {
			break
		}
		if tries >= RepairLowerTries || cut < from+step {
			return rep, err
		}
		cut -= step
		step *= 2
	}
	to = cut
	rep.To = to
	bodies, err := r.readLinked(ctx, queueID, producer, from, to, top)
	if err != nil {
		return rep, err
	}
	for i, b := range bodies {
		if err := r.storeOne(b.Entry, b.Signature, b.Ciphertext, &rep); err != nil {
			return rep, fmt.Errorf("repair: store sequence %d: %w", from+uint64(i), err)
		}
		rep.Last = from + uint64(i)
	}
	if err := r.storeOne(top.Entry, top.Signature, top.Ciphertext, &rep); err != nil {
		return rep, fmt.Errorf("repair: store sequence %d: %w", to, err)
	}
	rep.Last = to
	return rep, nil
}

func (r *Repairer) storeOne(e queueentry.Entry, sig, ct []byte, rep *RepairReport) error {
	err := r.Store.Append(e, sig, ct)
	if errors.Is(err, queuestore.ErrAlreadyStored) {
		// A normal send stored the entry while the range was read: it is held, and the round goes on.
		return nil
	}
	if err != nil {
		return err
	}
	rep.Stored++
	return nil
}

// readLinked reads entries from..to-1 from the peers, one peer at a time, and keeps the first range that links to
// the agreed top. Every peer is asked before a gap is reported: a gap needs W peers that say the first sequence
// is removed, and no peer that gives the range.
func (r *Repairer) readLinked(ctx context.Context, queueID []byte, producer [32]byte, from, to uint64,
	top queuestore.AcceptedRepair) ([]RepairBody, error) {
	var lastErr error
	absent := 0 // peers that said the first sequence of the range is not held
	for _, p := range r.Peers {
		if r.slow[p.Name()] {
			continue
		}
		bodies, err := r.readRange(ctx, p, queueID, producer, from, int(to-from))
		var gone repairAbsent
		if errors.As(err, &gone) {
			absent++
			lastErr = err
			continue
		}
		if err != nil {
			lastErr = err
			continue
		}
		if err := r.checkLinked(bodies, queueID, producer, from, top); err != nil {
			lastErr = fmt.Errorf("peer %s: %w", p.Name(), err)
			continue
		}
		return bodies, nil
	}
	if absent >= r.W {
		return nil, fmt.Errorf("%w (sequence %d)", ErrRepairGap, from)
	}
	if lastErr == nil {
		lastErr = errors.New("no peer to read from")
	}
	return nil, fmt.Errorf("repair: entries %d to %d are not read from any peer that links to the agreed top: %w", from, to-1, lastErr)
}

// repairAbsent is a peer's answer that it holds no entry at a sequence the range needs.
type repairAbsent struct {
	seq  uint64
	peer string
}

func (e repairAbsent) Error() string {
	return fmt.Sprintf("peer %s holds no entry at sequence %d", e.peer, e.seq)
}

// readRange reads n entries from `from` in pages, each under a fresh challenge. A page is bounded by RepairReadMaxBytes.
func (r *Repairer) readRange(ctx context.Context, p RepairPeer, queueID []byte, producer [32]byte, from uint64, n int) ([]RepairBody, error) {
	out := make([]RepairBody, 0, n)
	seq := from
	for len(out) < n {
		challenge, err := r.Book.Issue()
		if err != nil {
			return nil, err
		}
		q := RepairQuery{QueueID: queueID, Producer: producer, Sequence: seq, Challenge: challenge,
			ReplicaSet: r.ReplicaSet, Certificate: r.CallerCert,
			MaxEntries: uint32(n - len(out)), MaxBytes: RepairReadMaxBytes}
		pctx, cancel := context.WithTimeout(ctx, RepairPeerTimeout)
		page, err := p.Read(pctx, q)
		cancel()
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || status.Code(err) == codes.DeadlineExceeded {
				// a peer that hangs on a read is skipped for the rest of the round.
				if r.slow == nil {
					r.slow = map[string]bool{}
				}
				r.slow[p.Name()] = true
			}
			return nil, fmt.Errorf("peer %s: read from sequence %d: %w", p.Name(), seq, err)
		}
		if len(page) == 0 {
			return nil, repairAbsent{seq: seq, peer: p.Name()}
		}
		for _, b := range page {
			if len(out) == n {
				break
			}
			if b.Entry.Sequence != seq {
				return nil, fmt.Errorf("peer %s gave sequence %d where %d was asked", p.Name(), b.Entry.Sequence, seq)
			}
			out = append(out, b)
			seq++
		}
	}
	return out, nil
}

// checkLinked checks every body from the top down: each entry hashes to the one above it, names this queue and
// producer, has its producer's signature and matches its ciphertext hash. Nothing is written before all of them pass.
func (r *Repairer) checkLinked(bodies []RepairBody, queueID []byte, producer [32]byte, from uint64, top queuestore.AcceptedRepair) error {
	expect := top.Entry.PrevEntryHash
	for i := len(bodies) - 1; i >= 0; i-- {
		b := bodies[i]
		seq := from + uint64(i)
		if b.Entry.Sequence != seq || !bytes.Equal(b.Entry.QueueID, queueID) || b.Entry.ProducerKey != producer {
			return fmt.Errorf("entry %d is not the one asked for", seq)
		}
		h, err := queueentry.EntryHash(b.Entry)
		if err != nil {
			return err
		}
		if h != expect {
			return fmt.Errorf("entry %d does not link to the entry above it", seq)
		}
		if err := r.verifyBody(b.Entry, b.Signature, b.Ciphertext); err != nil {
			return fmt.Errorf("entry %d: %w", seq, err)
		}
		if sha256.Sum256(b.Ciphertext) != b.Entry.CiphertextHash {
			return fmt.Errorf("entry %d: ciphertext does not match its hash", seq)
		}
		expect = b.Entry.PrevEntryHash
	}
	return nil
}
