package queuequorum

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ErrSignedDisabled is returned while signed replication is off. It is the default.
var ErrSignedDisabled = errors.New("signed replication is disabled (off by default)")

// The ADR-084 rule 6 profile: W=3 of R=5. The signed producer accepts no other.
const (
	SignedReplicas = 5
	SignedW        = 3
)

// DefaultReplicaTimeout bounds one replica's call (QG52). A late call keeps running: the
// node still stores the entry, and nothing waits for it.
const DefaultReplicaTimeout = 10 * time.Second

// SignedReplica is one queue node reached over gRPC. A reply counts only when ConfirmAppend
// verifies its signature under the provider the replica set names (ADR-084 amendment 1,
// QG26, QG47).
type SignedReplica struct {
	Name   string
	Client queuev1.QueueServiceClient
	// Key is the node key the replica set lists; Provider the account whose certificate
	// names it. Cert is the provider's certificate for Key (QG27, QG45): it is verified on
	// every append under the provider's present key, read at the finalized head.
	Key      [32]byte
	Provider [32]byte
	Cert     queuereplica.Certificate
}

// KeyReader returns the key that signs for an account at the finalized head (ADR-049
// Amendment 6). A read error means the replica does not vote for that append.
type KeyReader interface {
	PresentKey(ctx context.Context, account [32]byte) ([32]byte, error)
}

// SignedProducer writes to R signed replicas with write quorum W, pinned per provider.
// Each replica has one ordered lane (QG56): an entry is sent to a replica only after the
// previous call to that replica has returned.
type SignedProducer struct {
	Genesis  [32]byte
	Version  uint32
	Replicas []SignedReplica
	W        int
	Pins     *Pins
	Keys     KeyReader
	Timeout  time.Duration
	now      func() time.Time
	lanes    map[string]chan struct{}
}

// SignedResult names what happened to each replica (QG54, QG57).
type SignedResult struct {
	Acked  []string // only replicas whose own signature verified
	Forked []string // a replica answered AlreadyExists: a second entry at this sequence
	Failed map[string]error
}

// NewSignedProducer builds the signed producer only when enabled, and only with its pins and
// key reader (QG37, QG27). It refuses any set that is not the W=3 of R=5 profile, a node key
// listed twice, a certificate for another key, provider or chain, and a set with fewer
// distinct providers than W (QG53, QG54).
func NewSignedProducer(enabled bool, genesis [32]byte, version uint32, replicas []SignedReplica, w int, pins *Pins, keys KeyReader) (*SignedProducer, error) {
	if !enabled {
		return nil, ErrSignedDisabled
	}
	if pins == nil {
		return nil, errors.New("signed producer needs its pin file open (QG37)")
	}
	if keys == nil {
		return nil, errors.New("signed producer needs a finalized key reader (QG27)")
	}
	if len(replicas) != SignedReplicas || w != SignedW {
		return nil, fmt.Errorf("the signed profile is W=%d of R=%d (ADR-084 rule 6), got W=%d of R=%d", SignedW, SignedReplicas, w, len(replicas))
	}
	nodeKeys := map[[32]byte]bool{}
	providers := map[[32]byte]bool{}
	lanes := map[string]chan struct{}{}
	for _, r := range replicas {
		if r.Client == nil {
			return nil, fmt.Errorf("replica %s has no client", r.Name)
		}
		if r.Cert.NodeKey != r.Key || r.Cert.Provider != r.Provider || r.Cert.Genesis != genesis {
			return nil, fmt.Errorf("replica %s: its certificate names another key, provider or chain (QG27)", r.Name)
		}
		if nodeKeys[r.Key] {
			return nil, fmt.Errorf("replica %s: its node key is listed twice", r.Name)
		}
		nodeKeys[r.Key] = true
		providers[r.Provider] = true
		lanes[r.Name] = make(chan struct{}, 1)
	}
	if len(providers) < w {
		return nil, fmt.Errorf("the set has %d distinct providers, fewer than W=%d: it could never confirm (QG54)", len(providers), w)
	}
	return &SignedProducer{Genesis: genesis, Version: version, Replicas: replicas, W: w, Pins: pins, Keys: keys,
		Timeout: DefaultReplicaTimeout, now: time.Now, lanes: lanes}, nil
}

// asked is one replica's answer, sent to the producer's collector.
type asked struct {
	name  string
	reply queuestore.ReplicaReply
}

// Append sends the entry to the replicas and returns as soon as ConfirmAppend finds W providers
// with a valid signed durable, caught-up confirmation (QG52). A replica whose previous call is
// still in flight does not get this entry: it is reported as behind (QG56). A ciphertext that
// does not match the entry is refused before anything is sent.
func (p *SignedProducer) Append(ctx context.Context, e queueentry.Entry, signature, ciphertext []byte) (SignedResult, error) {
	res := SignedResult{Failed: map[string]error{}}
	if err := e.Validate(); err != nil {
		return res, err
	}
	if sha256.Sum256(ciphertext) != e.CiphertextHash {
		return res, errors.New("ciphertext does not match ciphertext_hash; nothing was sent")
	}
	entryHash, err := queueentry.EntryHash(e)
	if err != nil {
		return res, err
	}
	now := p.now()
	req := &queuev1.AppendRequest{
		QueueId:           e.QueueID,
		ProducerKey:       e.ProducerKey[:],
		Sequence:          e.Sequence,
		PrevEntryHash:     e.PrevEntryHash[:],
		Group:             e.Group,
		PayloadHash:       e.PayloadHash[:],
		CiphertextHash:    e.CiphertextHash[:],
		Deadline:          e.Deadline,
		ProducerSignature: signature,
		Ciphertext:        ciphertext,
	}
	refs := make([]queuestore.ReplicaRef, 0, len(p.Replicas))
	for _, r := range p.Replicas {
		refs = append(refs, queuestore.ReplicaRef{Key: r.Key, Provider: r.Provider})
	}

	// Collector: buffered so that a late call never blocks on the producer returning.
	results := make(chan asked, len(p.Replicas))
	callCtx := context.WithoutCancel(ctx) // a caller's cancel does not stop a node from storing
	started := 0
	for _, r := range p.Replicas {
		if err := p.checkReplica(ctx, r, now); err != nil {
			res.Failed[r.Name] = err
			continue
		}
		started++
		go func(r SignedReplica) {
			lane := p.lanes[r.Name]
			// QG56: wait for the previous entry's call to this replica, at most one timeout.
			select {
			case lane <- struct{}{}:
			case <-time.After(p.timeout()):
				results <- asked{name: r.Name, reply: queuestore.ReplicaReply{Key: r.Key, EntryHash: entryHash,
					Sequence: e.Sequence, Err: errors.New("behind: the previous entry to this replica is still in flight (QG56)")}}
				return
			}
			defer func() { <-lane }()
			c, cancel := context.WithTimeout(callCtx, p.timeout())
			defer cancel()
			reply := p.askOne(c, r, req, entryHash, e.Sequence)
			if reply.Err != nil && status.Code(reply.Err) == codes.AlreadyExists {
				// QG57: a fork answer after the W-th vote is still reported, here.
				log.Printf("queuequorum: replica %s reports a fork at sequence %d", r.Name, e.Sequence)
			}
			results <- asked{name: r.Name, reply: reply}
		}(r)
	}

	var replies []queuestore.ReplicaReply
	for n := 0; n < started; n++ {
		select {
		case a := <-results:
			replies = append(replies, a.reply)
			switch {
			case a.reply.Err != nil && status.Code(a.reply.Err) == codes.AlreadyExists:
				res.Forked = append(res.Forked, a.name)
				res.Failed[a.name] = a.reply.Err
			case a.reply.Err != nil:
				res.Failed[a.name] = a.reply.Err
			case !p.signatureVerifies(a.name, a.reply):
				res.Failed[a.name] = errors.New("reply signature does not verify under the replica's node key (QG57)")
			default:
				res.Acked = append(res.Acked, a.name)
			}
			if queuestore.ConfirmAppend(p.W, p.Genesis, refs, entryHash, e.Sequence, replies) == nil {
				sortResult(&res)
				return res, nil
			}
		case <-ctx.Done():
			sortResult(&res)
			return res, fmt.Errorf("%w: caller stopped after %d of %d replies: %v", queuestore.ErrNoQuorum, len(replies), started, ctx.Err())
		}
	}
	sortResult(&res)
	return res, fmt.Errorf("%w: %d valid signed confirmations, need %d; failed %s; forked %v",
		queuestore.ErrNoQuorum, len(res.Acked), p.W, failedNames(res.Failed), res.Forked)
}

// checkReplica is the per-append gate of QG27 and QG37: the provider's present key is read at
// the finalized head, the certificate must verify under it, and the node key must be the pinned
// one. A failure is no vote for this append.
func (p *SignedProducer) checkReplica(ctx context.Context, r SignedReplica, now time.Time) error {
	present, err := p.Keys.PresentKey(ctx, r.Provider)
	if err != nil {
		return fmt.Errorf("present key not readable at the finalized head: %w", err)
	}
	if err := queuereplica.Verify(r.Cert, p.Genesis, r.Provider, present, now); err != nil {
		return err
	}
	pinned, ok := p.Pins.Lookup(p.Version, r.Provider)
	if !ok {
		// The pin is on disk before this key's first vote can count (QG55a).
		if err := p.Pins.Pin(p.Version, r.Provider, r.Key); err != nil {
			return err
		}
		return nil
	}
	if pinned != r.Key {
		return errors.New("node key is not the pinned key of this provider: no vote until repair (QG37)")
	}
	return nil
}

// signatureVerifies checks a reply's signature itself, so a reply is named as acknowledged only
// when its own signature verifies (QG57). ConfirmAppend makes the vote decision.
func (p *SignedProducer) signatureVerifies(name string, reply queuestore.ReplicaReply) bool {
	for _, r := range p.Replicas {
		if r.Name != name {
			continue
		}
		if reply.Status != queuestore.StatusConfirmed {
			return false
		}
		msg := queuestore.ConfirmMessage(p.Genesis, r.Provider, reply.EntryHash, reply.Sequence, reply.Status)
		return ed25519.Verify(ed25519.PublicKey(r.Key[:]), msg, reply.Signature)
	}
	return false
}

// askOne asks one replica and turns its answer into a reply for ConfirmAppend. A failed call is a
// reply with Err set, which casts no vote.
func (p *SignedProducer) askOne(ctx context.Context, rep SignedReplica, req *queuev1.AppendRequest,
	entryHash [32]byte, sequence uint64) queuestore.ReplicaReply {
	out := queuestore.ReplicaReply{Key: rep.Key, EntryHash: entryHash, Sequence: sequence}
	resp, err := rep.Client.Append(ctx, req)
	if err != nil {
		out.Err = err
		return out
	}
	out.Status = byte(resp.GetStatus())
	out.Signature = resp.GetSignature()
	return out
}

func (p *SignedProducer) timeout() time.Duration {
	if p.Timeout <= 0 {
		return DefaultReplicaTimeout
	}
	return p.Timeout
}

func failedNames(m map[string]error) string {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, n := range names {
		parts = append(parts, n+": "+m[n].Error())
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func sortResult(r *SignedResult) {
	sort.Strings(r.Acked)
	sort.Strings(r.Forked)
}
