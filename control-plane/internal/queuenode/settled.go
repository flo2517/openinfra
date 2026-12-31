package queuenode

import (
	"context"

	"github.com/openinfra/network/internal/callerauth"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// maxSettledCount bounds one settled-state question: at most this many sequences per answer.
const maxSettledCount = 64

// doSettledState answers a replica's question about the state of a range (ADR-084 Amendment 3, proposed).
// It is gated like a repair answer: the caller must be a replica of the queue's set with its certificate.
// An older node has no such route and answers Unimplemented, which an asker counts as undecided.
func (n *Node) doSettledState(ctx context.Context, msg []byte, caller callerauth.Request) (proto.Message, error) {
	var b queuev1.SettledStateRequest
	if err := proto.Unmarshal(msg, &b); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if len(b.ProducerKey) != 32 || len(b.Challenge) != 32 || len(b.QueueId) == 0 {
		return nil, status.Error(codes.InvalidArgument, "producer_key and challenge must be 32 bytes, queue_id set")
	}
	if b.FromSequence == 0 || b.Count == 0 || b.Count > maxSettledCount {
		return nil, status.Error(codes.InvalidArgument, "from_sequence must be set and count between 1 and 64")
	}
	if len(b.EntryHashes) > int(b.Count) {
		return nil, status.Error(codes.InvalidArgument, "more entry hashes than sequences asked")
	}
	for _, h := range b.EntryHashes {
		if len(h) != 32 {
			return nil, status.Error(codes.InvalidArgument, "every entry hash must be 32 bytes")
		}
	}
	admitted, err := n.repairCaller(ctx, b.QueueId, b.ReplicaSet, b.ReplicaCertificate, caller)
	if err != nil {
		return nil, err
	}
	cert := n.cert.Load()
	if n.cfg.Signer == nil || cert == nil || !n.cfg.Store.CaughtUp() ||
		uint64(n.cfg.Now().Unix()) >= cert.NotAfter {
		return nil, status.Error(codes.Unavailable, "this replica cannot answer for the chain now; the asker counts it as undecided")
	}
	consumers := queuestore.SortConsumers(admitted.Policy.Consumers)
	var producer, challenge [32]byte
	copy(producer[:], b.ProducerKey)
	copy(challenge[:], b.Challenge)
	first, lines, err := n.cfg.Store.SettledView(b.QueueId, producer, b.FromSequence, int(b.Count), consumers)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	height, err := n.finalHeight()
	if err != nil {
		return nil, status.Error(codes.Unavailable, "the finalized height cannot be read; refusing")
	}
	provider := cert.Provider
	sig := n.cfg.Signer.SignSettled(queuestore.SettledMessage(n.cfg.Genesis, provider, b.QueueId, producer, challenge,
		height, first, consumers, lines))
	key := n.cfg.Signer.PublicKey()
	certRaw, err := queuereplica.MarshalCertificate(*cert)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	resp := &queuev1.SettledStateResponse{
		ReplicaKey: key[:], Provider: provider[:], Height: height, FirstRetained: first,
		ReplicaCertificate: certRaw, Signature: sig,
	}
	for _, l := range lines {
		e := &queuev1.SettledEntry{Sequence: l.Sequence, Held: l.Held}
		if l.Held {
			e.EntryHash = l.Hash[:]
		}
		for j, con := range consumers {
			c := con
			e.Consumers = append(e.Consumers, &queuev1.SettledConsumer{Consumer: c[:], State: uint32(l.States[j])})
		}
		resp.Entries = append(resp.Entries, e)
	}
	return resp, nil
}
