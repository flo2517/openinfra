package queuequorum

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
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

// SignedReplica is one queue node reached over gRPC. The producer does not take the node's
// word: a reply counts only when ConfirmAppend verifies its signature under the provider
// the replica set names (ADR-084 amendment 1, QG26, QG47).
type SignedReplica struct {
	Name   string
	Client queuev1.QueueServiceClient
	// Key is the node key the replica set lists; Provider the account whose certificate
	// names it. Cert is the provider's certificate for Key (QG27, QG45): it is verified
	// on every append under the provider's present key, read at the finalized head.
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
type SignedProducer struct {
	Genesis  [32]byte
	Version  uint32
	Replicas []SignedReplica
	W        int
	Pins     *Pins
	Keys     KeyReader
	Timeout  time.Duration
	now      func() time.Time
}

// SignedResult names what happened to each replica (QG54).
type SignedResult struct {
	Acked  []string
	Forked []string // a replica answered AlreadyExists: a second entry at this sequence, alert on it
	Failed map[string]error
}

// NewSignedProducer builds the signed producer only when enabled, and only with its pins
// opened (QG37): enabled=true alone is not enough. It refuses any set that is not the
// W=3 of R=5 profile, a node key listed twice, a replica without a certificate end, and a
// set with fewer distinct providers than W, which could never confirm (QG53, QG54).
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
	}
	if len(providers) < w {
		return nil, fmt.Errorf("the set has %d distinct providers, fewer than W=%d: it could never confirm (QG54)", len(providers), w)
	}
	timeout := DefaultReplicaTimeout
	return &SignedProducer{Genesis: genesis, Version: version, Replicas: replicas, W: w, Pins: pins, Keys: keys, Timeout: timeout, now: time.Now}, nil
}

// Append sends the entry to the replicas and returns as soon as ConfirmAppend finds W
// providers with a valid signed durable, caught-up confirmation (QG52). It returns an
// error naming the replicas that failed, when fewer than W confirm. A ciphertext that does
// not match the entry is refused before anything is sent.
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
	var voting []SignedReplica
	for _, r := range p.Replicas {
		// QG27: the provider's present key is read at the finalized head on every append. A
		// read failure, or a certificate that does not verify under that key, is no vote.
		present, err := p.Keys.PresentKey(ctx, r.Provider)
		if err != nil {
			res.Failed[r.Name] = fmt.Errorf("present key not readable at the finalized head: %w", err)
			continue
		}
		if err := queuereplica.Verify(r.Cert, p.Genesis, r.Provider, present, now); err != nil {
			res.Failed[r.Name] = err
			continue
		}
		pinned, ok := p.Pins.Lookup(p.Version, r.Provider)
		if !ok {
			// The pin is on disk before this key's first vote can count.
			if err := p.Pins.Pin(p.Version, r.Provider, r.Key); err != nil {
				res.Failed[r.Name] = err
				continue
			}
		} else if pinned != r.Key {
			res.Failed[r.Name] = errors.New("node key is not the pinned key of this provider: no vote until repair (QG37)")
			continue
		}
		voting = append(voting, r)
	}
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
	// Late replies go to a buffered channel, so no call blocks on the producer returning.
	results := make(chan asked, len(voting))
	callCtx := context.WithoutCancel(ctx) // a caller's cancel does not stop a node from storing
	for _, r := range voting {
		go func(r SignedReplica) {
			c, cancel := context.WithTimeout(callCtx, p.timeout())
			defer cancel()
			results <- asked{name: r.Name, reply: p.askOne(c, r, req, entryHash, e.Sequence)}
		}(r)
	}
	var replies []queuestore.ReplicaReply
	for n := 0; n < len(voting); n++ {
		select {
		case a := <-results:
			replies = append(replies, a.reply)
			switch {
			case a.reply.Err != nil && status.Code(a.reply.Err) == codes.AlreadyExists:
				res.Forked = append(res.Forked, a.name)
			case a.reply.Err != nil:
				res.Failed[a.name] = a.reply.Err
			default:
				res.Acked = append(res.Acked, a.name)
			}
			if queuestore.ConfirmAppend(p.W, p.Genesis, refs, entryHash, e.Sequence, replies) == nil {
				sortResult(&res)
				return res, nil
			}
		case <-ctx.Done():
			sortResult(&res)
			return res, fmt.Errorf("%w: caller stopped after %d of %d replies: %v", ErrNoQuorum(), len(replies), len(voting), ctx.Err())
		}
	}
	sortResult(&res)
	return res, fmt.Errorf("%w: %d replies received of %d replicas, need %d valid signed confirmations; failed %s; forked %v", ErrNoQuorum(), len(res.Acked), len(p.Replicas), p.W, failedNames(res.Failed), res.Forked)
}

// ErrNoQuorum is the write-quorum error of the confirmation rule.
func ErrNoQuorum() error { return queuestore.ErrNoQuorum }

type asked struct {
	name  string
	reply queuestore.ReplicaReply
}

func (p *SignedProducer) timeout() time.Duration {
	if p.Timeout <= 0 {
		return DefaultReplicaTimeout
	}
	return p.Timeout
}

// askOne asks one replica and turns its answer into a reply for ConfirmAppend. A failed
// call is a reply with Err set, which casts no vote.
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

func failedNames(m map[string]error) string {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	out := "["
	for i, n := range names {
		if i > 0 {
			out += ", "
		}
		out += n + ": " + m[n].Error()
	}
	return out + "]"
}

func sortResult(r *SignedResult) {
	sort.Strings(r.Acked)
	sort.Strings(r.Forked)
}
