package queuenode

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/callerauth"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuestore"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// repairRequestTTL bounds one signed repair request's life (the node refuses anything longer than 300 s).
const repairRequestTTL = time.Minute

// GRPCPeer is a healthy replica reached over its signed gRPC routes (ADR-084 Amendment 2). Each
// request is signed by the caller's node key, names the peer's provider as its audience, and carries
// the caller's replica certificate in the message. The connection step is separate (dialing with
// insecure credentials for now); TLS replaces only that step.
type GRPCPeer struct {
	name     string
	conn     *grpc.ClientConn
	client   queuev1.QueueServiceClient
	key      ed25519.PrivateKey
	genesis  [32]byte
	provider [32]byte
}

// DialGRPCPeer connects to one replica at addr, whose provider account is provider. key is the
// caller's node key and genesis the chain's genesis hash.
func DialGRPCPeer(addr string, provider [32]byte, key ed25519.PrivateKey, genesis [32]byte) (*GRPCPeer, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("repair peer: the caller key is missing")
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	return &GRPCPeer{name: addr, conn: conn, client: queuev1.NewQueueServiceClient(conn), key: key, genesis: genesis, provider: provider}, nil
}

// DialGRPCPeerTLS connects to a replica at a non-loopback address over TLS 1.3 (ADR-084 Amendment 3). creds
// is queuetls.NewCredentials: it checks the replica certificate on connecting and at an interval.
func DialGRPCPeerTLS(addr string, provider [32]byte, key ed25519.PrivateKey, genesis [32]byte, creds credentials.TransportCredentials) (*GRPCPeer, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("repair peer: the caller key is missing")
	}
	if creds == nil {
		return nil, errors.New("repair peer: transport credentials are required off loopback")
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		return nil, err
	}
	return &GRPCPeer{name: addr, conn: conn, client: queuev1.NewQueueServiceClient(conn), key: key, genesis: genesis, provider: provider}, nil
}

// Close releases the connection.
func (p *GRPCPeer) Close() error { return p.conn.Close() }

// Name is the peer's address.
func (p *GRPCPeer) Name() string { return p.name }

// sign returns the signed metadata for one call with body (the request message bytes).
func (p *GRPCPeer) sign(ctx context.Context, method string, msg proto.Message) (context.Context, error) {
	body, err := proto.Marshal(msg)
	if err != nil {
		return nil, err
	}
	headers, err := callerauth.SignedHeaders(p.key, p.genesis, p.provider, method, 0, repairRequestTTL, time.Now(), callerauth.GRPCFrame(body))
	if err != nil {
		return nil, err
	}
	pairs := make([]string, 0, 2*len(headers))
	for k, v := range headers {
		pairs = append(pairs, k, v)
	}
	return metadata.AppendToOutgoingContext(ctx, pairs...), nil
}

// Answer asks the peer whether it holds the query's sequence, under the query's challenge.
func (p *GRPCPeer) Answer(ctx context.Context, q RepairQuery) (queuestore.RepairAnswer, bool, error) {
	req := &queuev1.RepairAnswerRequest{QueueId: q.QueueID, ProducerKey: q.Producer[:], Sequence: q.Sequence,
		Challenge: q.Challenge[:], ReplicaSet: q.ReplicaSet, ReplicaCertificate: q.Certificate}
	sctx, err := p.sign(ctx, PathRepairAnswer, req)
	if err != nil {
		return queuestore.RepairAnswer{}, false, err
	}
	resp, err := p.client.RepairAnswer(sctx, req)
	if err != nil {
		return queuestore.RepairAnswer{}, false, err
	}
	if !resp.Found {
		return queuestore.RepairAnswer{Expired: resp.Expired}, false, nil
	}
	var a queuestore.RepairAnswer
	copy(a.Key[:], resp.ReplicaKey)
	copy(a.Provider[:], resp.Provider)
	copy(a.EntryHash[:], resp.EntryHash)
	a.Height = resp.Height
	a.Signature = resp.Signature
	a.Certificate = resp.ReplicaCertificate
	return a, true, nil
}

// Read asks the peer for bodies from the query's sequence on, within the peer's own limits.
func (p *GRPCPeer) Read(ctx context.Context, q RepairQuery) ([]RepairBody, error) {
	req := &queuev1.RepairReadRequest{QueueId: q.QueueID, ProducerKey: q.Producer[:], FromSequence: q.Sequence,
		MaxEntries: q.MaxEntries, MaxBytes: q.MaxBytes, ReplicaSet: q.ReplicaSet, ReplicaCertificate: q.Certificate}
	sctx, err := p.sign(ctx, PathRepairRead, req)
	if err != nil {
		return nil, err
	}
	resp, err := p.client.RepairRead(sctx, req)
	if err != nil {
		return nil, err
	}
	out := make([]RepairBody, 0, len(resp.Bodies))
	for _, b := range resp.Bodies {
		var e queueentry.Entry
		e.QueueID = q.QueueID
		e.ProducerKey = q.Producer
		e.Sequence = b.Sequence
		copy(e.PrevEntryHash[:], b.PrevEntryHash)
		e.Group = b.Group
		copy(e.PayloadHash[:], b.PayloadHash)
		copy(e.CiphertextHash[:], b.CiphertextHash)
		e.Deadline = b.Deadline
		out = append(out, RepairBody{Entry: e, Signature: b.ProducerSignature, Ciphertext: b.Ciphertext})
	}
	return out, nil
}

// Settled asks the peer for the states of a range (ADR-084 Amendment 5). The answer is decoded here and checked
// by the asker, never trusted as it comes.
func (p *GRPCPeer) Settled(ctx context.Context, q SettledQuery) (SettledAnswer, error) {
	req := &queuev1.SettledStateRequest{QueueId: q.QueueID, ProducerKey: q.Producer[:], FromSequence: q.From,
		Count: uint32(q.Count), Challenge: q.Challenge[:], ReplicaSet: q.ReplicaSet, ReplicaCertificate: q.Certificate}
	sctx, err := p.sign(ctx, PathSettledState, req)
	if err != nil {
		return SettledAnswer{}, err
	}
	resp, err := p.client.SettledState(sctx, req)
	if err != nil {
		return SettledAnswer{}, err
	}
	var a SettledAnswer
	copy(a.Key[:], resp.ReplicaKey)
	copy(a.Provider[:], resp.Provider)
	a.Height = resp.Height
	a.First = resp.FirstRetained
	a.Certificate = resp.ReplicaCertificate
	a.Signature = resp.Signature
	for _, e := range resp.Entries {
		l := queuestore.SettledLine{Sequence: e.Sequence, Held: e.Held}
		if e.Held && len(e.EntryHash) == 32 {
			copy(l.Hash[:], e.EntryHash)
		}
		for _, c := range e.Consumers {
			l.States = append(l.States, byte(c.State))
		}
		a.Lines = append(a.Lines, l)
	}
	if len(resp.Entries) > 0 {
		for _, c := range resp.Entries[0].Consumers {
			var acc [32]byte
			copy(acc[:], c.Consumer)
			a.Consumers = append(a.Consumers, acc)
		}
	}
	return a, nil
}

// Provider is the provider account the peer was dialed for.
func (p *GRPCPeer) Provider() [32]byte { return p.provider }
