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
// names that key, and where the node is reached. Only the certificate is trusted; the URL is not
// (a node at a wrong URL cannot sign for a key its certificate does not name). The URL is matched
// to its provider, never to a position (QG62).
type ReplicaEntry struct {
	Provider [32]byte
	Key      [32]byte
	Cert     queuereplica.Certificate
	URL      string
}

// Resolved is the result of resolving a replica list: the five replicas (R is never lowered, QG62),
// the snapshot they were checked against, and the number of replicas that can vote now.
type Resolved struct {
	Replicas []SignedReplica
	Snapshot Snapshot
	Usable   int
}

// ResolveReplicas checks a replica list against the queue's registry record (QG61). The providers
// must recompute the replica set commitment, the queue commitment must recompute from the owner,
// the queue id, the policy and that replica set, and it must equal the record the chain keeps at
// the same finalized head the keys are read at. The record must be registered and not retired.
// The list must have exactly one entry per provider.
//
// An entry whose certificate fails under its provider's present key is kept as an unavailable
// replica, with its reason. A send goes on while at least W replicas are usable; fewer is refused
// and names every unusable entry.
func ResolveReplicas(ctx context.Context, genesis [32]byte, queueID []byte, policy tenantclient.QueuePolicy,
	entries []ReplicaEntry, reader SnapshotReader, now time.Time, w int) (Resolved, error) {
	if err := policy.Validate(); err != nil {
		return Resolved{}, err
	}
	providers := make([][32]byte, 0, len(entries))
	for _, e := range entries {
		providers = append(providers, e.Provider)
	}
	replicaSet, err := tenantclient.ReplicaSetCommitment(providers)
	if err != nil {
		return Resolved{}, err
	}
	if len(entries) != SignedReplicas {
		return Resolved{}, fmt.Errorf("the replica list has %d entries, the profile needs %d", len(entries), SignedReplicas)
	}
	policyHash, err := tenantclient.PolicyHash(policy)
	if err != nil {
		return Resolved{}, err
	}
	commitment := tenantclient.QueueCommitment(queueID, policy.Owner, replicaSet, policyHash)

	accounts := append([][32]byte(nil), providers...)
	snap, err := reader.Read(ctx, accounts, policy.Owner, tenantclient.QueueIDHash(policy.Owner, queueID))
	if err != nil {
		return Resolved{}, fmt.Errorf("finalized read not available: %w", err)
	}
	switch {
	case !snap.Record.Found:
		return Resolved{}, errors.New("the queue is not registered on the finalized chain (QG61)")
	case snap.Record.Retired:
		return Resolved{}, errors.New("the queue is retired on the finalized chain (QG61)")
	case snap.Record.Commitment != commitment:
		return Resolved{}, errors.New("the replica list, policy or queue does not recompute the chain's commitment (QG61)")
	}

	sort.Slice(entries, func(i, j int) bool { return bytes.Compare(entries[i].Provider[:], entries[j].Provider[:]) < 0 })
	out := make([]SignedReplica, 0, len(entries))
	usable := 0
	// one node key counts once. Entries are sorted by provider, so the first provider that names a key
	// counts and a later provider naming the same key is unavailable.
	keyOwner := map[[32]byte][32]byte{}
	for _, e := range entries {
		r := SignedReplica{Name: fmt.Sprintf("%x", e.Provider[:]), Key: e.Key, Provider: e.Provider, Cert: e.Cert}
		err := checkEntry(genesis, e, snap.Keys, now)
		if err == nil {
			if owner, dup := keyOwner[e.Key]; dup {
				err = fmt.Errorf("its node key is already the node key of provider %x: one node key counts once", owner[:4])
			} else {
				keyOwner[e.Key] = e.Provider
			}
		}
		if err != nil {
			r.Unavailable = fmt.Errorf("provider %x: %w", e.Provider[:4], err)
		} else {
			usable++
		}
		out = append(out, r)
	}
	res := Resolved{Replicas: out, Snapshot: snap, Usable: usable}
	if usable < w {
		return res, fmt.Errorf("only %d of %d replicas can vote, need %d: %v", usable, len(entries), w, unavailableNames(out))
	}
	return res, nil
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

func unavailableNames(rs []SignedReplica) []string {
	var out []string
	for _, r := range rs {
		if r.Unavailable != nil {
			out = append(out, r.Unavailable.Error())
		}
	}
	return out
}
