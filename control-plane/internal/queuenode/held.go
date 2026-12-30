package queuenode

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuequery"
	"github.com/openinfra/network/internal/queuestore"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// ADR-060 Amendment 4: the held-entry query. It answers what this node holds
// at one sequence of one producer's chain, with the stored entry's digest and
// never the payload. It works after the entry's expiry and without a lease,
// so that a producer can recover a pending send. Only the producer's own key
// can ask, so no one else can probe a queue.

// Rate bounds, per minute: per producer key and for the node as a whole.
const (
	queryPerProducerPerMinute = 30
	queryPerNodePerMinute     = 300
)

// queryLimiter is a sliding one-minute window, per producer and per node.
type queryLimiter struct {
	mu     sync.Mutex
	node   []time.Time
	perKey map[[32]byte][]time.Time
}

func (l *queryLimiter) allow(now time.Time, producer [32]byte) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := now.Add(-time.Minute)
	l.node = prune(l.node, cut)
	if l.perKey == nil {
		l.perKey = map[[32]byte][]time.Time{}
	}
	l.perKey[producer] = prune(l.perKey[producer], cut)
	if len(l.node) >= queryPerNodePerMinute || len(l.perKey[producer]) >= queryPerProducerPerMinute {
		return false
	}
	l.node = append(l.node, now)
	l.perKey[producer] = append(l.perKey[producer], now)
	return true
}

func prune(ts []time.Time, cut time.Time) []time.Time {
	i := 0
	for i < len(ts) && ts[i].Before(cut) {
		i++
	}
	return ts[i:]
}

// heldEntryHandler serves HeldEntry without the caller headers of the other
// routes: the producer's query signature is its authentication.
func (n *Node) heldEntryHandler() grpc.MethodHandler {
	return func(_ any, _ context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
		var msg []byte
		if err := dec(&msg); err != nil {
			return nil, status.Error(codes.InvalidArgument, "malformed message")
		}
		if len(msg) > maxMessageBytes {
			return nil, status.Error(codes.InvalidArgument, "message too large")
		}
		resp, err := n.doHeldEntry(msg)
		if err != nil {
			return nil, err
		}
		return resp, nil
	}
}

func (n *Node) doHeldEntry(msg []byte) (proto.Message, error) {
	var q queuev1.HeldEntryRequest
	if err := proto.Unmarshal(msg, &q); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if len(q.ProducerKey) != 32 || len(q.Genesis) != 32 || len(q.Provider) != 32 {
		return nil, status.Error(codes.InvalidArgument, "producer, genesis and provider must be 32 bytes")
	}
	if len(q.QueueId) == 0 {
		return nil, status.Error(codes.InvalidArgument, "queue id is required")
	}
	var producer [32]byte
	copy(producer[:], q.ProducerKey)
	if compositesig.ShortID(q.CompositePublicKey) != producer {
		return nil, status.Error(codes.PermissionDenied, "producer key does not match the composite public key")
	}
	if !bytes.Equal(q.Genesis, n.cfg.Genesis[:]) || !bytes.Equal(q.Provider, n.cfg.Provider[:]) {
		return nil, status.Error(codes.PermissionDenied, "the query is for another chain or node")
	}
	now := n.cfg.Now()
	if q.ValidUntil <= uint64(now.Unix()) || q.ValidUntil-uint64(now.Unix()) > queuequery.MaxLifetimeSeconds {
		return nil, status.Error(codes.PermissionDenied, "the query is expired or lives too long")
	}
	if err := compositesig.Verify(q.CompositePublicKey, queuequery.Context, queuequery.Core(&q), q.QuerySignature); err != nil {
		return nil, status.Error(codes.PermissionDenied, err.Error())
	}
	// In this order: the list, in memory, so a producer that is not on it takes
	// nothing from the limit the listed ones share; then the limit; then the
	// admission, which reads the chain, so a flood does not reach the chain.
	admitted, err := n.listedProducer(q.QueueId, q.CompositePublicKey)
	if err != nil {
		return nil, status.Error(codes.PermissionDenied, err.Error())
	}
	if !n.held.allow(now, producer) {
		return nil, status.Error(codes.ResourceExhausted, "held-entry queries are rate-limited; retry later")
	}
	if err := n.currentAdmission(q.QueueId, admitted); err != nil {
		return nil, status.Error(codes.PermissionDenied, err.Error())
	}
	n.gate.Lock()
	defer n.gate.Unlock()
	height, err := n.finalHeight()
	if err != nil {
		return nil, status.Error(codes.Unavailable, "the finalized height cannot be read; refusing")
	}
	stored, err := n.cfg.Store.Get(q.QueueId, producer, q.Sequence)
	switch {
	case errors.Is(err, queuestore.ErrNotFound):
		return &queuev1.HeldEntryResponse{Held: false, FinalizedHeight: height}, nil
	case err != nil:
		return nil, status.Error(codes.FailedPrecondition, "the entry cannot be read here: "+err.Error())
	}
	digest, err := queueentry.EntryHash(stored.Entry)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &queuev1.HeldEntryResponse{Held: true, EntryDigest: digest[:], FinalizedHeight: height}, nil
}
