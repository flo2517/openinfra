package queuequorum

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"

	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuestore"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// ErrSignedDisabled is returned while signed replication is off. It is the default: a
// producer reaches the signed fan-out only when the gate is switched on in configuration.
var ErrSignedDisabled = errors.New("signed replication is disabled (off by default)")

// SignedReplica is one queue node reached over gRPC. The producer does not take the
// node's word: a reply counts only when ConfirmAppend verifies its signature under the
// provider the replica set names (ADR-084 amendment 1, QG26, QG47).
type SignedReplica struct {
	Name   string
	Client queuev1.QueueServiceClient
	// Key is the node key the replica set lists (its replica_key) and Provider the
	// account whose certificate names it.
	Key      [32]byte
	Provider [32]byte
}

// SignedProducer writes to R signed replicas with write quorum W.
type SignedProducer struct {
	Genesis  [32]byte
	Replicas []SignedReplica
	W        int
}

// NewSignedProducer builds the signed producer only when enabled. The floor is the one
// of NewProducer: at least three replicas, and 1 <= W <= R.
func NewSignedProducer(enabled bool, genesis [32]byte, replicas []SignedReplica, w int) (*SignedProducer, error) {
	if !enabled {
		return nil, ErrSignedDisabled
	}
	if len(replicas) < 3 {
		return nil, fmt.Errorf("a queue needs at least 3 replicas, got %d", len(replicas))
	}
	if w < 1 || w > len(replicas) {
		return nil, fmt.Errorf("write quorum %d must be between 1 and %d", w, len(replicas))
	}
	return &SignedProducer{Genesis: genesis, Replicas: replicas, W: w}, nil
}

// Append sends the entry to every replica in parallel and returns nil only when
// ConfirmAppend finds W providers whose replicas signed a durable, caught-up confirmation
// of this entry. A transport error, an unsigned reply or a bad signature is no vote.
// The ciphertext must hash to the entry's CiphertextHash; nothing is sent otherwise.
func (p *SignedProducer) Append(ctx context.Context, e queueentry.Entry, signature, ciphertext []byte) error {
	if err := e.Validate(); err != nil {
		return err
	}
	if sha256.Sum256(ciphertext) != e.CiphertextHash {
		return errors.New("ciphertext does not match ciphertext_hash; nothing was sent")
	}
	entryHash, err := queueentry.EntryHash(e)
	if err != nil {
		return err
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
	replies := make([]queuestore.ReplicaReply, len(p.Replicas))
	var wg sync.WaitGroup
	for i, rep := range p.Replicas {
		wg.Add(1)
		go func(i int, rep SignedReplica) {
			defer wg.Done()
			replies[i] = p.askOne(ctx, rep, req, entryHash, e.Sequence)
		}(i, rep)
	}
	wg.Wait()
	refs := make([]queuestore.ReplicaRef, 0, len(p.Replicas))
	for _, rep := range p.Replicas {
		refs = append(refs, queuestore.ReplicaRef{Key: rep.Key, Provider: rep.Provider})
	}
	return queuestore.ConfirmAppend(p.W, p.Genesis, refs, entryHash, e.Sequence, replies)
}

// askOne asks one replica and turns its answer into a reply for ConfirmAppend. A failed
// call becomes a reply with Err set, which casts no vote.
func (p *SignedProducer) askOne(ctx context.Context, rep SignedReplica, req *queuev1.AppendRequest,
	entryHash [32]byte, sequence uint64) queuestore.ReplicaReply {
	out := queuestore.ReplicaReply{Key: rep.Key, EntryHash: entryHash, Sequence: sequence}
	if rep.Client == nil {
		out.Err = errors.New("no client for replica " + rep.Name)
		return out
	}
	resp, err := rep.Client.Append(ctx, req)
	if err != nil {
		out.Err = err
		return out
	}
	out.Status = byte(resp.GetStatus())
	out.Signature = resp.GetSignature()
	return out
}
