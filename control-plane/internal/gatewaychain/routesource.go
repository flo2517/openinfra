package gatewaychain

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/gateway"
)

// RouteChain is the finalized read the route source needs: the group's leases, each
// lease's facts and its provider, the provider's present key, and the head's number.
// *blockchainbridge.Registrar satisfies it.
type RouteChain interface {
	LeaseChain
	PresentKeyAt(ctx context.Context, head string, account [32]byte) ([32]byte, error)
	HeaderNumberAt(ctx context.Context, head string) (uint64, error)
}

// RecordFetcher reads a lease's signed endpoint record at a block (gateway.LeaseRecordClient).
type RecordFetcher interface {
	Fetch(ctx context.Context, lease, block uint64) ([]byte, error)
}

// RouteSource is a gateway.RouteSource over the chain and the mailboxes. The group
// comes from the chain (the replica group of consumer and commitment). For each live
// lease the chain gives the provider and the present key; the address comes only from
// the lease's signed record, which must verify under that key and pass the address
// rule. A lease whose record cannot be read or verified gets no target: it is not
// routed (fail closed for that lease). The view's number and hash are the pinned head.
type RouteSource struct {
	Chain         RouteChain
	Records       RecordFetcher
	Genesis       [32]byte
	Now           func() time.Time
	AllowLoopback bool
}

// FinalizedView implements gateway.RouteSource.
func (s RouteSource) FinalizedView(ctx context.Context, consumer, commitment [32]byte) (gateway.FinalizedView, bool, error) {
	head, err := headFor(ctx)
	if err != nil {
		return gateway.FinalizedView{}, false, err
	}
	number, err := s.Chain.HeaderNumberAt(ctx, head)
	if err != nil {
		return gateway.FinalizedView{}, false, err
	}
	leases, found, err := s.Chain.ReplicaLeasesAt(ctx, head, consumer, commitment)
	if err != nil {
		return gateway.FinalizedView{}, false, err
	}
	if !found {
		return gateway.FinalizedView{}, false, nil
	}
	hash, err := hashBytes(head)
	if err != nil {
		return gateway.FinalizedView{}, false, err
	}
	view := gateway.FinalizedView{Number: number, Hash: hash, Targets: map[uint64]gateway.Target{}}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	for _, lease := range leases {
		facts, ok, err := s.Chain.FinalizedLeaseFactsAt(ctx, head, lease)
		if err != nil {
			return gateway.FinalizedView{}, false, err
		}
		// Active and before its end at this head (reader rule 3, Amendment 3).
		if !ok || !facts.Active || number >= uint64(facts.End) {
			continue
		}
		present, err := s.Chain.PresentKeyAt(ctx, head, facts.Provider)
		if err != nil {
			return gateway.FinalizedView{}, false, err
		}
		wire, err := s.Records.Fetch(ctx, lease, number)
		if err != nil {
			continue
		}
		rec, err := gateway.VerifyLeaseRecord(wire, s.Genesis, facts.Provider, lease, ed25519.PublicKey(present[:]), now())
		if err != nil {
			continue
		}
		if err := gateway.CheckLeaseAddress(rec, s.AllowLoopback); err != nil {
			continue
		}
		view.Targets[lease] = gateway.Target{
			Endpoint: rec.HostPort,
			Account:  facts.Provider,
			Genesis:  s.Genesis,
			Key:      append([]byte(nil), present[:]...),
		}
	}
	return view, true, nil
}

// hashBytes reads a 0x-prefixed 32-byte block hash.
func hashBytes(head string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(strings.TrimPrefix(head, "0x"))
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("head %q is not a 32-byte hash", head)
	}
	copy(out[:], b)
	return out, nil
}

var _ RouteChain = (*blockchainbridge.Registrar)(nil)
