package queuenode

import (
	"context"
	"errors"
	"fmt"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueentry"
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
	// Head returns the checker's finalized height.
	Head func() (uint64, error)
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
	head, err := r.Head()
	if err != nil {
		return queuestore.AcceptedRepair{}, fmt.Errorf("repair: finalized height: %w", err)
	}
	// Present keys at the checker's own head: an answer must be signed by the provider's key then.
	var set []queuestore.ReplicaRef
	for _, p := range r.ReplicaSet {
		var prov [32]byte
		copy(prov[:], p)
		// QG88: an unreadable key is no vote, not a failed repair. That provider's answers have no
		// member key to match, so they count for nothing, and the other providers still can.
		key, err := r.PresentKey(prov)
		if err != nil {
			continue
		}
		set = append(set, queuestore.ReplicaRef{Key: key, Provider: prov})
	}
	q := RepairQuery{QueueID: queueID, Producer: producer, Sequence: seq, Challenge: challenge, ReplicaSet: r.ReplicaSet, Certificate: r.CallerCert}
	var answers []queuestore.RepairAnswer
	notHeld := 0 // peers that answered, and said they hold no such entry
	var bodies []RepairBody
	var bodyPeers []RepairPeer
	for _, p := range r.Peers {
		pctx, pcancel := context.WithTimeout(ctx, RepairPeerTimeout) // QG90: a slow peer costs its own timeout only
		a, found, err := p.Answer(pctx, q)
		pcancel()
		if err == nil && !found {
			notHeld++
		}
		if err != nil || !found {
			continue
		}
		answers = append(answers, a)
		bodyPeers = append(bodyPeers, p)
	}
	if len(answers) < r.W {
		if notHeld >= r.W {
			return queuestore.AcceptedRepair{}, fmt.Errorf("%w (sequence %d)", ErrNotHeld, seq)
		}
		return queuestore.AcceptedRepair{}, fmt.Errorf("repair: %d answers for sequence %d, need %d", len(answers), seq, r.W)
	}
	var lastErr error
	for _, p := range bodyPeers {
		bq := q
		bq.MaxEntries = 1
		bctx, bcancel := context.WithTimeout(ctx, RepairPeerTimeout)
		bs, err := p.Read(bctx, bq)
		bcancel()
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
