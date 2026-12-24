package gatewaychain

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/gateway"
	"sort"
)

// RouteChain is the finalized read the route source needs: the group's leases, each
// lease's facts and its provider, the provider's present key, and the head's number.
// *blockchainbridge.Registrar satisfies it.
type RouteChain interface {
	LeaseChain
	PresentKeyAt(ctx context.Context, head string, account [32]byte) ([32]byte, error)
	HeaderNumberAt(ctx context.Context, head string) (uint64, error)
	// ChainTimeAt reads the chain's clock at the head.
	ChainTimeAt(ctx context.Context, head string) (time.Time, error)
}

// RecordFetcher reads a lease's signed endpoint record at a block (gateway.LeaseRecordClient).
// accept checks one answer and returns its signed_at; the newest verified answer is kept (GC19).
type RecordFetcher interface {
	Fetch(ctx context.Context, lease, block uint64, accept func([]byte) (uint64, bool)) ([]byte, error)
}

// fetchConcurrency bounds the record reads of one refresh (GC14). recordBudget is the one
// time budget for all of a refresh's record reads (GC14b): a silent mailbox cannot hold a
// refresh past it, and the leases then use their kept records.
const (
	fetchConcurrency = 8
	recordBudget     = 3 * time.Second
)

// kept is the last verified record of a lease, with the key it verified under (GC14).
type kept struct {
	target   gateway.Target
	signedAt uint64
	lifetime uint32
	key      [32]byte
	lease    uint64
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

	mu   sync.Mutex
	keep map[uint64]kept
}

// FinalizedView implements gateway.RouteSource.
func (s *RouteSource) FinalizedView(ctx context.Context, consumer, commitment [32]byte) (gateway.FinalizedView, bool, error) {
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
	chainTime, err := s.Chain.ChainTimeAt(ctx, head)
	if err != nil {
		return gateway.FinalizedView{}, false, err
	}
	view.ChainTime = chainTime
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	// GC14b: one budget for every record read of this refresh.
	fctx, cancel := context.WithTimeout(ctx, recordBudget)
	defer cancel()
	var (
		wg  sync.WaitGroup
		vmu sync.Mutex
		sem = make(chan struct{}, fetchConcurrency)
	)
	for _, lease := range leases {
		facts, ok, err := s.Chain.FinalizedLeaseFactsAt(ctx, head, lease)
		if err != nil {
			return gateway.FinalizedView{}, false, err
		}
		// Active and before its end at this head (reader rule 3, Amendment 3).
		if !ok || !facts.Active || number >= uint64(facts.End) {
			s.forget(lease)
			continue
		}
		present, err := s.Chain.PresentKeyAt(ctx, head, facts.Provider)
		if err != nil {
			return gateway.FinalizedView{}, false, err
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(lease uint64, facts blockchainbridge.LeaseFacts, present [32]byte) {
			defer wg.Done()
			defer func() { <-sem }()
			t, ok := s.resolve(fctx, lease, number, facts.Provider, present, now())
			vmu.Lock()
			defer vmu.Unlock()
			if ok {
				view.Targets[lease] = t
			}
		}(lease, facts, present)
	}
	wg.Wait()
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

// resolve returns the lease's target from a verified record, or from the last verified
// record while that record's own lifetime runs and its key is unchanged (GC14).
func (s *RouteSource) resolve(ctx context.Context, lease, number uint64, provider, present [32]byte, now time.Time) (gateway.Target, bool) {
	accept := func(wire []byte) (uint64, bool) {
		rec, err := gateway.VerifyLeaseRecord(wire, s.Genesis, provider, lease, ed25519.PublicKey(present[:]), now)
		if err != nil || gateway.CheckLeaseAddress(rec, s.AllowLoopback) != nil {
			return 0, false
		}
		return rec.SignedAt, true
	}
	wire, err := s.Records.Fetch(ctx, lease, number, accept)
	if err == nil {
		rec, err := gateway.VerifyLeaseRecord(wire, s.Genesis, provider, lease, ed25519.PublicKey(present[:]), now)
		if err == nil {
			// The address is the record's: host_port, P (port) and C (container_port). The key
			// comes from the chain, never from the record (GP4).
			t := gateway.TargetOf(rec)
			t.Key = append([]byte(nil), present[:]...)
			t.Fingerprint = rec.KeyFingerprint
			// GC17: a record older than the one kept under the same key does not replace it,
			// and the newer kept address is the one served.
			s.mu.Lock()
			k, have := s.keep[lease]
			s.mu.Unlock()
			if have && k.key == present && k.signedAt > rec.SignedAt && now.Unix() < int64(k.signedAt)+int64(k.lifetime) {
				return k.target, true
			}
			s.remember(lease, kept{target: t, signedAt: rec.SignedAt, lifetime: rec.Lifetime, key: present, lease: lease})
			return t, true
		}
	}
	// No mailbox served a verifiable record: the last one still lives while its own
	// lifetime runs, the key is the same and the lease is live (GC14).
	s.mu.Lock()
	k, ok := s.keep[lease]
	s.mu.Unlock()
	if ok && k.key == present && now.Unix() < int64(k.signedAt)+int64(k.lifetime) {
		return k.target, true
	}
	return gateway.Target{}, false
}

func (s *RouteSource) remember(lease uint64, k kept) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keep == nil {
		s.keep = map[uint64]kept{}
	}
	s.keep[lease] = k
}

func (s *RouteSource) forget(lease uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.keep, lease)
}

// maxOwnLeasesPerRefresh bounds the own-domain leases read in one refresh (their own budget, so a
// customer's leases cannot use up the group's record budget).
const maxOwnLeasesPerRefresh = 64

// OwnTargets implements gateway.OwnLeaseSource. For each lease in want, at the pinned head of ctx:
// the lease must be Active, before its end, and belong to the declaring account (its consumer). Its
// present key is read and its signed record must verify under it. A lease that fails a check, or
// whose read errors, is left out; the others still count.
func (s *RouteSource) OwnTargets(ctx context.Context, want map[uint64][32]byte) (map[uint64]gateway.Target, error) {
	out := map[uint64]gateway.Target{}
	if len(want) == 0 {
		return out, nil
	}
	head, err := headFor(ctx)
	if err != nil {
		return out, err
	}
	number, err := s.Chain.HeaderNumberAt(ctx, head)
	if err != nil {
		return out, err
	}
	leases := make([]uint64, 0, len(want))
	for l := range want {
		leases = append(leases, l)
	}
	sort.Slice(leases, func(i, j int) bool { return leases[i] < leases[j] })
	if len(leases) > maxOwnLeasesPerRefresh {
		leases = leases[:maxOwnLeasesPerRefresh]
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	fctx, cancel := context.WithTimeout(ctx, recordBudget)
	defer cancel()
	for _, lease := range leases {
		facts, ok, err := s.Chain.FinalizedLeaseFactsAt(ctx, head, lease)
		if err != nil || !ok || !facts.Active || number >= uint64(facts.End) {
			continue
		}
		if facts.Consumer != want[lease] {
			continue // not the declaring account's lease at this head
		}
		present, err := s.Chain.PresentKeyAt(ctx, head, facts.Provider)
		if err != nil {
			continue
		}
		t, ok := s.resolve(fctx, lease, number, facts.Provider, present, now())
		if ok {
			out[lease] = t
		}
	}
	return out, nil
}
