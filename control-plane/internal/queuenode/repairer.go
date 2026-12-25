package queuenode

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
)

// RepairQuery is one question to a peer: its answer for one sequence under one challenge, or its
// bodies from one sequence on.
type RepairQuery struct {
	QueueID    []byte
	Producer   [32]byte
	Sequence   uint64
	Challenge  [32]byte
	ReplicaSet [][]byte // the provider accounts the admission committed to
	// Certificate is the caller's replica certificate (ADR-084 Amendment 2): the answering node checks it.
	Certificate []byte
	MaxEntries  uint32
	MaxBytes    uint32
}

// RepairBody is one body a peer returned. The caller checks it, never trusts it.
type RepairBody struct {
	Entry      queueentry.Entry
	Signature  []byte
	Ciphertext []byte
}

// RepairPeer is a healthy replica the behind replica can ask. The gRPC client implements it in
// production; tests implement it in process.
type RepairPeer interface {
	Name() string
	// Provider is the provider account this peer was configured for. An answer must name it (QG99).
	Provider() [32]byte
	// Answer returns the peer's answer for the query's sequence, and found=false when it holds no entry.
	Answer(ctx context.Context, q RepairQuery) (queuestore.RepairAnswer, bool, error)
	// Read returns bodies from the query's sequence on, in order, within the peer's own limits.
	Read(ctx context.Context, q RepairQuery) ([]RepairBody, error)
}

// Repairer brings one replica's copy of one producer's chain up to date, sequence by sequence
// (ADR-084 Amendment 2). It stops at the first sequence it cannot accept.
type Repairer struct {
	Store   *queuestore.Store
	Genesis [32]byte
	// Self is the behind replica's own provider: its own answers never count.
	Self [32]byte
	// W is the number of distinct providers that must agree (the write quorum, ADR-084).
	W     int
	Book  *queuestore.ChallengeBook
	Peers []RepairPeer
	// ReplicaSet is the admitted set's provider accounts, in the order the commitment was made.
	ReplicaSet [][]byte
	// PresentKey returns a provider's present node key at the checker's own finalized head
	// (ADR-049 Amendment 6, QG73). An answer must be signed by that key. A failed read refuses.
	PresentKey func(provider [32]byte) ([32]byte, error)
	// CallerCert is this replica's own replica certificate, attached to every repair request. Its
	// key signs the requests (the transport's business); it is never the provider's account key.
	CallerCert []byte
	// Producers are the producer's composite public keys from the policy. The body's signature
	// is checked against the one whose short id is the producer.
	Producers [][]byte
	// Head returns the checker's finalized height. It is read after the answers arrive (QG86): a peer
	// one block ahead of this replica is then judged by the height the replica reads at that point.
	Head func() (uint64, error)
	// slow holds the peers that timed out in this round. A round asks them no more (QG108); the round
	// is per Repairer, since AutoRepair builds one for each round.
	slow map[string]bool
}

// RepairReport says how far the repair got.
type RepairReport struct {
	From, To uint64
	Stored   int
	Last     uint64 // highest sequence stored or confirmed present
}

// ErrNotHeld reports that at least W peers answered that they do not hold a sequence, so no quorum
// holds it. It is final for this replica (QG84): it was removed by retention everywhere, or never
// stored, and no repair can bring it back. The replica must not loop on it.
var ErrNotHeld = errors.New("repair: no quorum holds this sequence (removed by retention or never stored); not repairable here")

// ErrRepairFork reports that a healthy replica quorum holds a different entry at a sequence the
// replica already has. Both entries are kept on disk as a fork proof; nothing is chosen.
type ErrRepairFork struct {
	Sequence   uint64
	LocalHash  [32]byte
	QuorumHash [32]byte
	// LocalSignature and QuorumSignature are the producer signatures of the two entries.
	LocalSignature  []byte
	QuorumSignature []byte
}

func (e ErrRepairFork) Error() string {
	return fmt.Sprintf("repair: fork at sequence %d: local %x (signature %x), quorum %x (signature %x); both entries kept on disk, nothing chosen",
		e.Sequence, e.LocalHash, e.LocalSignature, e.QuorumHash, e.QuorumSignature)
}

// Repair fetches and checks each sequence in [from, to] (inclusive). A sequence the replica
// already holds must match the quorum, or the repair reports a fork. A sequence it lacks must be
// the next one (no hole). The first failure stops the repair; entries before it stay stored.
func (r *Repairer) Repair(ctx context.Context, queueID []byte, producer [32]byte, from, to uint64) (RepairReport, error) {
	rep := RepairReport{From: from, To: to}
	if from == 0 || to < from {
		return rep, errors.New("repair: range must start at 1 or later and end at or after its start")
	}
	if r.Book == nil || r.PresentKey == nil || r.Head == nil {
		return rep, errors.New("repair: a challenge book, the present-key read and the head are required")
	}
	for seq := from; seq <= to; seq++ {
		local, err := r.Store.Get(queueID, producer, seq)
		hasLocal := err == nil
		if err != nil && !errors.Is(err, queuestore.ErrNotFound) {
			return rep, err
		}
		if !hasLocal && seq != r.Store.Tip(queueID, producer)+1 {
			return rep, fmt.Errorf("repair: sequence %d is missing and the next one is %d: hole, not repaired", seq, r.Store.Tip(queueID, producer)+1)
		}
		accepted, err := r.fetch(ctx, queueID, producer, seq)
		// The peers swept this replica's own tip: the chain goes on from the next sequence, which
		// must chain to the tip or Append refuses it, so no fork gets in.
		if err != nil && hasLocal && seq == r.Store.Tip(queueID, producer) && errors.Is(err, ErrNotHeld) {
			continue
		}
		if err != nil {
			return rep, err
		}
		if hasLocal {
			localHash, err := queueentry.EntryHash(local.Entry)
			if err != nil {
				return rep, err
			}
			if localHash == accepted.EntryHash {
				rep.Last = seq
				continue
			}
			// Keep both: Append records the proof of the conflict and refuses with ErrFork.
			// A write error here is not a fork: it is reported as such, and the fork proof may be missing.
			if err := r.Store.Append(accepted.Entry, accepted.Signature, accepted.Ciphertext); err != nil && !errors.Is(err, queuestore.ErrFork) {
				return rep, fmt.Errorf("repair: keep the quorum entry at sequence %d: %w", seq, err)
			}
			return rep, ErrRepairFork{Sequence: seq, LocalHash: localHash, QuorumHash: accepted.EntryHash,
				LocalSignature: local.Signature, QuorumSignature: accepted.Signature}
		}
		// A normal send may have stored the same entry meanwhile (QG90): that is the same entry, not an error.
		err = r.Store.Append(accepted.Entry, accepted.Signature, accepted.Ciphertext)
		if err != nil && !errors.Is(err, queuestore.ErrAlreadyStored) {
			return rep, fmt.Errorf("repair: store sequence %d: %w", seq, err)
		}
		if err == nil {
			rep.Stored++
		}
		rep.Last = seq
	}
	return rep, nil
}

// fetch asks every peer for the answer to one sequence under a fresh challenge, counts the quorum
// and takes the body from the first peer whose body passes every check.
func (r *Repairer) fetch(ctx context.Context, queueID []byte, producer [32]byte, seq uint64) (queuestore.AcceptedRepair, error) {
	challenge, err := r.Book.Issue()
	if err != nil {
		return queuestore.AcceptedRepair{}, err
	}
	// QG99: the members of the set are the node keys that the answers prove. An answer is signed by a
	// node key, and that key is named by the replica certificate the provider's present key signed.
	// A provider whose answer has no such certificate counts for nothing (QG88 and QG99).
	var set []queuestore.ReplicaRef
	q := RepairQuery{QueueID: queueID, Producer: producer, Sequence: seq, Challenge: challenge, ReplicaSet: r.ReplicaSet, Certificate: r.CallerCert}
	var answers []queuestore.RepairAnswer
	notHeld := 0 // peers that answered, and said they hold no such entry
	var bodies []RepairBody
	var bodyPeers []RepairPeer
	// QG108: all peers are asked at once, so one that hangs costs one timeout for the sequence, not one
	// after another. A peer that timed out is skipped for the rest of the round.
	type reply struct {
		a     queuestore.RepairAnswer
		found bool
		err   error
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
			pctx, pcancel := context.WithTimeout(ctx, RepairPeerTimeout) // QG90: a slow peer costs its own timeout only
			defer pcancel()
			a, found, err := p.Answer(pctx, q)
			replies[i] = reply{a: a, found: found, err: err}
		}(i, p)
	}
	wg.Wait()
	for i, p := range r.Peers {
		rp := replies[i]
		// QG108: a peer that timed out is skipped for the round. gRPC reports its own deadline, not context's.
		if errors.Is(rp.err, context.DeadlineExceeded) || status.Code(rp.err) == codes.DeadlineExceeded {
			if r.slow == nil {
				r.slow = map[string]bool{}
			}
			r.slow[p.Name()] = true
		}
		if rp.err == nil && !rp.found {
			notHeld++
		}
		if rp.err != nil || !rp.found {
			continue
		}
		a := rp.a
		member, err := r.verifyAnswer(a, p.Provider())
		if err != nil {
			continue
		}
		answers = append(answers, a)
		set = append(set, member)
		bodyPeers = append(bodyPeers, p)
	}
	if len(answers) < r.W {
		if notHeld >= r.W {
			return queuestore.AcceptedRepair{}, fmt.Errorf("%w (sequence %d)", ErrNotHeld, seq)
		}
		return queuestore.AcceptedRepair{}, fmt.Errorf("repair: %d answers for sequence %d, need %d", len(answers), seq, r.W)
	}
	// QG86: the head is read now, after the answers, so the checker's height is never behind an answer
	// that a peer gave at a later block.
	head, err := r.Head()
	if err != nil {
		return queuestore.AcceptedRepair{}, fmt.Errorf("repair: finalized height: %w", err)
	}
	// An answer may name a block this replica's own node has not read yet. Wait for the own head to reach the
	// W-th lowest answer height among the answers for the same entry, for at most RepairHeadWait; the checker
	// then accepts answers up to two blocks ahead. One replica that signs a height far ahead cannot make every
	// entry wait, and one that answers another entry or a very old height does not move the wait.
	target := waitTarget(answers, r.W, head)
	for deadline := time.Now().Add(RepairHeadWait); head+queuestore.RepairAheadBlocks < target && time.Now().Before(deadline); {
		select {
		case <-ctx.Done():
			return queuestore.AcceptedRepair{}, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
		if head, err = r.Head(); err != nil {
			return queuestore.AcceptedRepair{}, fmt.Errorf("repair: finalized height: %w", err)
		}
	}
	var lastErr error
	for _, p := range bodyPeers {
		if r.slow[p.Name()] {
			continue
		}
		bq := q
		bq.MaxEntries = 1
		bctx, bcancel := context.WithTimeout(ctx, RepairPeerTimeout)
		bs, err := p.Read(bctx, bq)
		bcancel()
		// QG108: a peer that answered and then hangs on the body is skipped for the rest of the round too.
		if err != nil && (errors.Is(err, context.DeadlineExceeded) || status.Code(err) == codes.DeadlineExceeded) {
			if r.slow == nil {
				r.slow = map[string]bool{}
			}
			r.slow[p.Name()] = true
		}
		if err != nil || len(bs) == 0 || bs[0].Entry.Sequence != seq {
			lastErr = fmt.Errorf("peer %s gave no body for sequence %d: %v", p.Name(), seq, err)
			continue
		}
		bodies = append(bodies, bs[0])
		c := queuestore.RepairCheck{
			Genesis: r.Genesis, Self: r.Self, QueueID: queueID, Producer: producer, Challenge: challenge,
			Sequence: seq, Head: head, ReplicaSet: set, W: r.W, Answers: answers,
			Entry: bs[0].Entry, Signature: bs[0].Signature, Ciphertext: bs[0].Ciphertext,
			VerifyBody: r.verifyBody,
		}
		accepted, err := queuestore.CheckRepairEntry(c)
		if err != nil {
			lastErr = err
			continue
		}
		return accepted, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no body")
	}
	return queuestore.AcceptedRepair{}, fmt.Errorf("repair: sequence %d not accepted: %w", seq, lastErr)
}

// verifyBody checks the producer's composite signature over the entry core, with the producer
// key whose short id is the entry's producer (ADR-060 §2, the append context).
func (r *Repairer) verifyBody(e queueentry.Entry, signature, _ []byte) error {
	core, err := queueentry.CoreBytes(e)
	if err != nil {
		return err
	}
	for _, pub := range r.Producers {
		if compositesig.ShortID(pub) == e.ProducerKey {
			return compositesig.Verify(pub, appendContext, core, signature)
		}
	}
	return errors.New("no listed producer key matches this entry")
}

// RepairHeadWait bounds the wait for the own head to reach the wait target.
const RepairHeadWait = 6 * time.Second

// errSkipped marks a peer that the round no longer asks (QG108).
var errSkipped = errors.New("peer skipped in this round after a timeout")

// maxRepairCertBytes bounds an answer's certificate before it is parsed (QG99).
const maxRepairCertBytes = 4096

// verifyAnswer checks that an answer comes from the provider the peer was configured for and from the
// node key that the provider's present key certified for that provider. It returns the member the
// answer proves: the node key, listed under the provider (QG99). An answer that does not verify is no vote.
func (r *Repairer) verifyAnswer(a queuestore.RepairAnswer, asked [32]byte) (queuestore.ReplicaRef, error) {
	if a.Provider != asked {
		return queuestore.ReplicaRef{}, errors.New("answer names another provider than the peer it came from")
	}
	listed := false
	for _, p := range r.ReplicaSet {
		if len(p) == 32 && bytes.Equal(p, asked[:]) {
			listed = true
		}
	}
	if !listed {
		return queuestore.ReplicaRef{}, errors.New("the answering provider is not in the replica set")
	}
	if len(a.Certificate) == 0 || len(a.Certificate) > maxRepairCertBytes {
		return queuestore.ReplicaRef{}, errors.New("answer has no usable replica certificate")
	}
	c, err := queuereplica.ParseCertificate(a.Certificate)
	if err != nil {
		return queuestore.ReplicaRef{}, err
	}
	if c.Provider != asked || c.Genesis != r.Genesis || c.NodeKey != a.Key {
		return queuestore.ReplicaRef{}, errors.New("certificate does not name this provider, group and node key")
	}
	present, err := r.PresentKey(asked)
	if err != nil {
		return queuestore.ReplicaRef{}, err
	}
	if err := queuereplica.Verify(c, r.Genesis, asked, present, time.Now()); err != nil {
		return queuestore.ReplicaRef{}, err
	}
	return queuestore.ReplicaRef{Key: a.Key, Provider: asked}, nil
}

// waitTarget is the height this replica's own head must reach before the answers are judged: the W-th lowest
// answer height among the answers that can still count together, that is, that name the same entry and are not
// too old for this head. Zero when no entry has W such answers: waiting would not change the result.
func waitTarget(answers []queuestore.RepairAnswer, w int, head uint64) uint64 {
	if w <= 0 {
		return 0
	}
	byHash := map[[32]byte][]uint64{}
	for _, a := range answers {
		if a.Height < head && head-a.Height > queuestore.RepairWindowBlocks {
			continue
		}
		byHash[a.EntryHash] = append(byHash[a.EntryHash], a.Height)
	}
	var target uint64
	for _, heights := range byHash {
		if len(heights) < w {
			continue
		}
		sort.Slice(heights, func(i, j int) bool { return heights[i] < heights[j] })
		if target == 0 || heights[w-1] < target {
			target = heights[w-1]
		}
	}
	return target
}

// Holders asks every peer whether it holds seq and counts the answers that pass the checks a repair makes.
// It reads no bodies: the behind check uses it to see whether a quorum is ahead of this replica.
func (r *Repairer) Holders(ctx context.Context, queueID []byte, producer [32]byte, seq uint64) (int, error) {
	challenge, err := r.Book.Issue()
	if err != nil {
		return 0, err
	}
	q := RepairQuery{QueueID: queueID, Producer: producer, Sequence: seq, Challenge: challenge, ReplicaSet: r.ReplicaSet, Certificate: r.CallerCert}
	type reply struct {
		a     queuestore.RepairAnswer
		found bool
		err   error
	}
	replies := make([]reply, len(r.Peers))
	var wg sync.WaitGroup
	for i, p := range r.Peers {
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
	// QG138: an answer counts only when its certificate, its signature over this challenge and its entry
	// check out, and the peers are counted per entry: the most that agree on one entry is the count.
	votes := map[[32]byte]map[[32]byte]bool{} // entry hash -> provider accounts that answered it
	for i, p := range r.Peers {
		rp := replies[i]
		if rp.err != nil || !rp.found {
			continue
		}
		a := rp.a
		if _, err := r.verifyAnswer(a, p.Provider()); err != nil {
			continue
		}
		msg := queuestore.RepairAnswerMessage(r.Genesis, a.Provider, queueID, challenge, a.EntryHash, seq, a.Height)
		if !ed25519.Verify(ed25519.PublicKey(a.Key[:]), msg, a.Signature) {
			continue
		}
		if votes[a.EntryHash] == nil {
			votes[a.EntryHash] = map[[32]byte]bool{}
		}
		votes[a.EntryHash][a.Provider] = true
	}
	held := 0
	for _, who := range votes {
		if len(who) > held {
			held = len(who)
		}
	}
	return held, nil
}
