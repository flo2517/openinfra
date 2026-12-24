package queuequorum

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/pkg/tenantclient"
)

// ReplicaEntry is one provider's line in a replica list: its node key, the certificate that
// names that key, and where the node is reached. Only the certificate is trusted; the URL is
// not (a node at a wrong URL cannot sign for a key its certificate does not name).
type ReplicaEntry struct {
	Provider [32]byte
	Key      [32]byte
	Cert     queuereplica.Certificate
	URL      string
}

// StaleEntry names a provider whose line in the list does not check out (its node key or address
// changed, or its certificate ended). The send goes on without it if the rest still reach W.
type StaleEntry struct {
	Provider [32]byte
	Err      error
}

// ResolveReplicas checks a replica list against the chain's commitment (QG53). The providers must
// recompute the commitment the queue was registered with, and there must be exactly one entry per
// provider: a list that fails these is refused whole. Each entry's certificate must name its node
// key and chain and verify under the provider's present key at the finalized head (QG27). An entry
// that fails is reported as stale and left out; the list is refused only when fewer than W entries
// still check out.
func ResolveReplicas(ctx context.Context, genesis [32]byte, commitment [32]byte, entries []ReplicaEntry,
	keys KeyReader, now time.Time, w int) ([]SignedReplica, []StaleEntry, error) {
	accounts := make([][32]byte, 0, len(entries))
	for _, e := range entries {
		accounts = append(accounts, e.Provider)
	}
	_, presentKeys, err := keys.KeysAtFinalized(ctx, accounts)
	if err != nil {
		return nil, nil, fmt.Errorf("finalized keys not readable: %w", err)
	}
	providers := make([][32]byte, 0, len(entries))
	for _, e := range entries {
		providers = append(providers, e.Provider)
	}
	got, err := tenantclient.ReplicaSetCommitment(providers)
	if err != nil {
		return nil, nil, err
	}
	if got != commitment {
		return nil, nil, errors.New("the replica list does not recompute the on-chain commitment (QG53)")
	}
	if len(entries) != SignedReplicas {
		return nil, nil, fmt.Errorf("the replica list has %d entries, the profile needs %d", len(entries), SignedReplicas)
	}
	sort.Slice(entries, func(i, j int) bool { return bytes.Compare(entries[i].Provider[:], entries[j].Provider[:]) < 0 })
	var out []SignedReplica
	var stale []StaleEntry
	for _, e := range entries {
		if err := checkEntry(genesis, e, presentKeys, now); err != nil {
			stale = append(stale, StaleEntry{Provider: e.Provider, Err: err})
			continue
		}
		out = append(out, SignedReplica{Name: fmt.Sprintf("p%x", e.Provider[:4]), Key: e.Key, Provider: e.Provider, Cert: e.Cert})
	}
	if len(out) < w {
		return nil, stale, fmt.Errorf("only %d of %d entries check out, need %d: stale entries %v", len(out), len(entries), w, staleNames(stale))
	}
	return out, stale, nil
}

func checkEntry(genesis [32]byte, e ReplicaEntry, present map[[32]byte][32]byte, now time.Time) error {
	if e.Cert.NodeKey != e.Key {
		return errors.New("its certificate names another node key (QG27)")
	}
	key, ok := present[e.Provider]
	if !ok {
		return errors.New("present key missing from the finalized read (QG59)")
	}
	return queuereplica.Verify(e.Cert, genesis, e.Provider, key, now)
}

func staleNames(s []StaleEntry) []string {
	out := make([]string, 0, len(s))
	for _, e := range s {
		out = append(out, fmt.Sprintf("provider %x: %v", e.Provider[:4], e.Err))
	}
	return out
}
