package queuenode

import (
	"context"
	"errors"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/callerauth"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuereplica"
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

// Limits on the repair routes (QG83): one minute window per caller account and per node. A
// repair round asks each peer once per sequence, so these are well above a healthy repair.
const (
	repairPerNodePerMinute   = 600
	repairPerCallerPerMinute = 200
)

// repairLimits is the node's own limiter for the repair routes. It keeps the caller accounts it sees.
type repairLimits struct {
	mu     sync.Mutex
	node   []time.Time
	perKey map[[32]byte][]time.Time
}

// allow reports whether one more repair request from caller fits the windows, and records it if so.
func (l *repairLimits) allow(now time.Time, caller [32]byte) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := now.Add(-time.Minute)
	l.node = prune(l.node, cut)
	if l.perKey == nil {
		l.perKey = map[[32]byte][]time.Time{}
	}
	l.perKey[caller] = prune(l.perKey[caller], cut)
	if len(l.node) >= repairPerNodePerMinute || len(l.perKey[caller]) >= repairPerCallerPerMinute {
		return false
	}
	l.node = append(l.node, now)
	l.perKey[caller] = append(l.perKey[caller], now)
	return true
}

// repairCaller is the check every repair route shares: the queue must be admitted, the request's
// replica set must be the one the admission committed to, and the caller must be one of its
// providers. The producer's own caller identity is not checked here yet (open point).
func (n *Node) repairCaller(ctx context.Context, queueID []byte, replicaSet [][]byte, certRaw []byte, req callerauth.Request) (*queueregistry.Admitted, error) {
	// QG83, QG91 and QG98, in this order: membership from memory and the node-key match, then the chain
	// read that verifies the certificate, and only then the caller limit and the replay record. A request
	// that does not verify spends neither.
	if n.cfg.Admissions == nil {
		return nil, status.Error(codes.PermissionDenied, "no queue admission is configured")
	}
	a, ok := n.cfg.Admissions.Admitted(queueID)
	if !ok {
		return nil, status.Error(codes.PermissionDenied, "queue is not admitted to this node")
	}
	cert, err := queuereplica.ParseCertificate(certRaw)
	if err != nil {
		return nil, status.Error(codes.PermissionDenied, "repair needs the caller's replica certificate: "+err.Error())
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
		if id == cert.Provider {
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
		return nil, status.Error(codes.PermissionDenied, "the certificate's provider is not in this queue's replica set")
	}
	if req.Account != cert.NodeKey {
		return nil, status.Error(codes.PermissionDenied, "request is not signed by the certificate's node key")
	}
	// The chain read: the certificate must verify under the provider's present key at the finalized head.
	if n.cfg.PresentKey == nil {
		return nil, status.Error(codes.FailedPrecondition, "no present-key reader: repair refused")
	}
	key, err := n.presents.get(ctx, n.cfg.Now(), cert.Provider, n.cfg.PresentKey)
	if err != nil {
		return nil, err
	}
	if err := queuereplica.Verify(cert, n.cfg.Genesis, cert.Provider, key, n.cfg.Now()); err != nil {
		return nil, status.Error(codes.PermissionDenied, err.Error())
	}
	// QG98: only a certificate that verifies counts against the limit and fills the replay log, so a
	// forged certificate that names a member cannot use up the repair limit for the real replicas.
	if !n.repairLimit.allow(n.cfg.Now(), cert.Provider) { // QG106: the allowance is per provider, so a new key does not renew it
		return nil, status.Error(codes.ResourceExhausted, "repair requests are rate limited")
	}
	if err := n.replay.take(replayKey(req), req.ExpiresAt, uint64(n.cfg.Now().Unix())); err != nil {
		return nil, status.Error(codes.PermissionDenied, err.Error())
	}
	if err := a.Current(n.cfg.Registry); err != nil {
		return nil, admitError(err)
	}
	return a, nil
}

// doRepairAnswer answers one repair challenge: this node signs that it holds the entry, with its
// body hash, the height it read at and the challenge bound in. It signs only when it is caught up
// and holds the entry, so a signature always means the entry is on its disk.
func (n *Node) doRepairAnswer(ctx context.Context, msg []byte, caller callerauth.Request) (proto.Message, error) {
	var b queuev1.RepairAnswerRequest
	if err := proto.Unmarshal(msg, &b); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if len(b.ProducerKey) != 32 || len(b.Challenge) != 32 || len(b.QueueId) == 0 {
		return nil, status.Error(codes.InvalidArgument, "producer_key and challenge must be 32 bytes, queue_id set")
	}
	if _, err := n.repairCaller(ctx, b.QueueId, b.ReplicaSet, b.ReplicaCertificate, caller); err != nil {
		return nil, err
	}
	// An expired certificate answers nothing, as it confirms nothing. That is an error, not
	// "not held": three such peers must not make the end of a chain.
	cert := n.cert.Load()
	if n.cfg.Signer == nil || cert == nil || !n.cfg.Store.CaughtUp() ||
		uint64(n.cfg.Now().Unix()) >= cert.NotAfter {
		return nil, status.Error(codes.Unavailable, "this replica cannot answer for the chain now; the asker counts it as undecided")
	}
	var pk, challenge [32]byte
	copy(pk[:], b.ProducerKey)
	copy(challenge[:], b.Challenge)
	st, err := n.cfg.Store.Get(b.QueueId, pk, b.Sequence)
	// An entry removed by retention is not held, and the answer says so: it is a gap, not the end of the chain.
	if errors.Is(err, queuestore.ErrExpired) {
		return &queuev1.RepairAnswerResponse{Found: false, Expired: true}, nil
	}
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
	provider := cert.Provider
	sig := n.cfg.Signer.SignRepairAnswer(queuestore.RepairAnswerMessage(n.cfg.Genesis, provider, b.QueueId, challenge, hash, b.Sequence, height))
	key := n.cfg.Signer.PublicKey()
	// QG99: the answer carries the certificate that names this node key, so the asker can check it
	// under the provider's present key. Nothing else proves the node key belongs to the provider.
	certRaw, err := queuereplica.MarshalCertificate(*cert)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &queuev1.RepairAnswerResponse{
		Found: true, EntryHash: hash[:], Height: height,
		ReplicaKey: key[:], Provider: provider[:], Signature: sig, ReplicaCertificate: certRaw,
	}, nil
}

// doRepairRead returns a run of stored bodies from from_sequence, in order, with no hole. It
// stops at the first missing sequence, at the entry or byte limit, and never returns more than
// the node's own caps. The caller checks every body itself (ADR-084 Amendment 2).
func (n *Node) doRepairRead(ctx context.Context, msg []byte, caller callerauth.Request) (proto.Message, error) {
	var b queuev1.RepairReadRequest
	if err := proto.Unmarshal(msg, &b); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if len(b.ProducerKey) != 32 || len(b.QueueId) == 0 {
		return nil, status.Error(codes.InvalidArgument, "producer_key must be 32 bytes, queue_id set")
	}
	if _, err := n.repairCaller(ctx, b.QueueId, b.ReplicaSet, b.ReplicaCertificate, caller); err != nil {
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
		if errors.Is(err, queuestore.ErrNotFound) || errors.Is(err, queuestore.ErrExpired) {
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
