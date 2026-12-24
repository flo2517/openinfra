package queuenode

import (
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/callerauth"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuestore"
	"github.com/openinfra/network/pkg/tenantclient"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// Limits on one repair read (ADR-084 Amendment 2). A read returns at most these, whatever the
// caller asks for, so a peer cannot pull a whole chain in one call.
const (
	RepairReadMaxEntries = 64
	RepairReadMaxBytes   = 1 << 20
)

// repairCaller is the check every repair route shares: the queue must be admitted, the request's
// replica set must be the one the admission committed to, and the caller must be one of its
// providers. The producer's own caller identity is not checked here yet (open point).
func (n *Node) repairCaller(queueID []byte, replicaSet [][]byte, caller [32]byte) (*queueregistry.Admitted, error) {
	a, err := n.admit(queueID)
	if err != nil {
		return nil, admitError(err)
	}
	providers := make([][32]byte, 0, len(replicaSet))
	listed := false
	for _, p := range replicaSet {
		if len(p) != 32 {
			return nil, status.Error(codes.InvalidArgument, "replica set holds a provider that is not 32 bytes")
		}
		var id [32]byte
		copy(id[:], p)
		providers = append(providers, id)
		if id == caller {
			listed = true
		}
	}
	commit, err := tenantclient.ReplicaSetCommitment(providers)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if commit != a.ReplicaSet {
		return nil, status.Error(codes.PermissionDenied, "replica set does not match the admitted commitment")
	}
	if !listed {
		return nil, status.Error(codes.PermissionDenied, "caller is not a provider of this queue's replica set")
	}
	return a, nil
}

// doRepairAnswer answers one repair challenge: this node signs that it holds the entry, with its
// body hash, the height it read at and the challenge bound in. It signs only when it is caught up
// and holds the entry, so a signature always means the entry is on its disk.
func (n *Node) doRepairAnswer(msg []byte, caller callerauth.Request) (proto.Message, error) {
	var b queuev1.RepairAnswerRequest
	if err := proto.Unmarshal(msg, &b); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if len(b.ProducerKey) != 32 || len(b.Challenge) != 32 || len(b.QueueId) == 0 {
		return nil, status.Error(codes.InvalidArgument, "producer_key and challenge must be 32 bytes, queue_id set")
	}
	if _, err := n.repairCaller(b.QueueId, b.ReplicaSet, caller.Account); err != nil {
		return nil, err
	}
	// QG85: an expired certificate answers nothing, as it confirms nothing.
	if n.cfg.Signer == nil || n.cfg.Certificate == nil || !n.cfg.Store.CaughtUp() ||
		uint64(n.cfg.Now().Unix()) >= n.cfg.Certificate.NotAfter {
		return &queuev1.RepairAnswerResponse{Found: false}, nil
	}
	var pk, challenge [32]byte
	copy(pk[:], b.ProducerKey)
	copy(challenge[:], b.Challenge)
	st, err := n.cfg.Store.Get(b.QueueId, pk, b.Sequence)
	if errors.Is(err, queuestore.ErrNotFound) {
		return &queuev1.RepairAnswerResponse{Found: false}, nil
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	hash, err := queueentry.EntryHash(st.Entry)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	height, err := n.finalHeight()
	if err != nil {
		return nil, status.Error(codes.Unavailable, "the finalized height cannot be read; refusing")
	}
	provider := n.cfg.Certificate.Provider
	sig := n.cfg.Signer.SignRepairAnswer(queuestore.RepairAnswerMessage(n.cfg.Genesis, provider, b.QueueId, challenge, hash, b.Sequence, height))
	key := n.cfg.Signer.PublicKey()
	return &queuev1.RepairAnswerResponse{
		Found: true, EntryHash: hash[:], Height: height,
		ReplicaKey: key[:], Provider: provider[:], Signature: sig,
	}, nil
}

// doRepairRead returns a run of stored bodies from from_sequence, in order, with no hole. It
// stops at the first missing sequence, at the entry or byte limit, and never returns more than
// the node's own caps. The caller checks every body itself (ADR-084 Amendment 2).
func (n *Node) doRepairRead(msg []byte, caller callerauth.Request) (proto.Message, error) {
	var b queuev1.RepairReadRequest
	if err := proto.Unmarshal(msg, &b); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if len(b.ProducerKey) != 32 || len(b.QueueId) == 0 {
		return nil, status.Error(codes.InvalidArgument, "producer_key must be 32 bytes, queue_id set")
	}
	if _, err := n.repairCaller(b.QueueId, b.ReplicaSet, caller.Account); err != nil {
		return nil, err
	}
	maxEntries := int(b.MaxEntries)
	if maxEntries == 0 || maxEntries > RepairReadMaxEntries {
		maxEntries = RepairReadMaxEntries
	}
	maxBytes := int(b.MaxBytes)
	if maxBytes == 0 || maxBytes > RepairReadMaxBytes {
		maxBytes = RepairReadMaxBytes
	}
	var pk [32]byte
	copy(pk[:], b.ProducerKey)
	out := &queuev1.RepairReadResponse{}
	total := 0
	for seq := b.FromSequence; len(out.Bodies) < maxEntries; seq++ {
		st, err := n.cfg.Store.Get(b.QueueId, pk, seq)
		if errors.Is(err, queuestore.ErrNotFound) {
			break
		}
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		size := len(st.Signature) + len(st.Ciphertext)
		if total+size > maxBytes {
			break
		}
		total += size
		out.Bodies = append(out.Bodies, &queuev1.RepairBody{
			Sequence:          st.Entry.Sequence,
			PrevEntryHash:     st.Entry.PrevEntryHash[:],
			Group:             st.Entry.Group,
			PayloadHash:       st.Entry.PayloadHash[:],
			CiphertextHash:    st.Entry.CiphertextHash[:],
			Deadline:          st.Entry.Deadline,
			ProducerSignature: st.Signature,
			Ciphertext:        st.Ciphertext,
		})
	}
	return out, nil
}
