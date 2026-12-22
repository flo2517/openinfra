package blockchainbridge

// Finalized reads for the ADR-069 gateway (ADR-038 Amendment 1, ADR-044 scope).
// Every read is at the finalized head, and every decode checks its lengths before
// it allocates. An unreadable or undecodable value is an error, never a guess: the
// gateway then fails closed (routes end within their bound).

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"golang.org/x/crypto/blake2b"
)

// maxReplicaCount bounds a group's stored lists before they are read, so a
// malformed value cannot make the reader allocate more than the chain allows.
// The chain's MaxReplicasPerGroup is far below this.
const maxReplicaCount = 256

// ErrBadGroupRecord is returned for a stored replica group that does not decode.
var ErrBadGroupRecord = errors.New("stored replica group does not decode")

// scheduledGroupKey is the storage key of Scheduling.ScheduledGroups[commitment]
// (Blake2_128Concat over the 32-byte commitment).
func scheduledGroupKey(commitment [32]byte) string {
	digest, _ := blake2b.New(16, nil)
	_, _ = digest.Write(commitment[:])
	key := append(twox128([]byte("Scheduling")), twox128([]byte("ScheduledGroups"))...)
	key = append(key, digest.Sum(nil)...)
	key = append(key, commitment[:]...)
	return "0x" + hex.EncodeToString(key)
}

// FinalizedReplicaLeases returns the lease ids of a replica group at the finalized
// head. found is false for a group the chain does not know.
func (r *Registrar) FinalizedReplicaLeases(ctx context.Context, commitment [32]byte) ([]uint64, bool, error) {
	head, err := r.rpc.FinalizedHead(ctx)
	if err != nil {
		return nil, false, err
	}
	value, found, err := r.rpc.Storage(ctx, scheduledGroupKey(commitment), head)
	if err != nil || !found {
		return nil, found, err
	}
	leases, err := decodeScheduledGroupLeases(value)
	if err != nil {
		return nil, true, err
	}
	return leases, true, nil
}

// decodeScheduledGroupLeases reads the lease_ids of a ScheduledGroup record. The
// record is consumer (32 bytes), workload_id_hashes (a list of 32-byte hashes), and
// lease_ids (a list of u64). The deliveries after it are not needed and not read.
func decodeScheduledGroupLeases(b []byte) ([]uint64, error) {
	if len(b) < 32 {
		return nil, ErrBadGroupRecord
	}
	rest := b[32:]
	hashes, rest, err := scaleList(rest, 32)
	if err != nil {
		return nil, err
	}
	_ = hashes
	ids, _, err := scaleList(rest, 8)
	if err != nil {
		return nil, err
	}
	leases := make([]uint64, 0, len(ids)/8)
	for i := 0; i < len(ids); i += 8 {
		leases = append(leases, binary.LittleEndian.Uint64(ids[i:i+8]))
	}
	return leases, nil
}

// scaleList reads a compact-length list of fixed-size items. It returns the items'
// bytes and the bytes after them. The count is checked against the bound and the
// remaining bytes before anything is sliced.
func scaleList(b []byte, itemSize int) ([]byte, []byte, error) {
	n, used, err := decodeCompactUint(b)
	if err != nil {
		return nil, nil, err
	}
	if n > maxReplicaCount {
		return nil, nil, fmt.Errorf("%w: list of %d items exceeds the bound", ErrBadGroupRecord, n)
	}
	body := b[used:]
	need := int(n) * itemSize
	if need > len(body) {
		return nil, nil, fmt.Errorf("%w: list runs past the record", ErrBadGroupRecord)
	}
	return body[:need], body[need:], nil
}

// LeaseFacts is what the chain says about one lease at the finalized head: its
// provider, its consumer (the tenant), and whether it is Active.
type LeaseFacts struct {
	Provider [32]byte
	Consumer [32]byte
	Active   bool
}

// FinalizedLeaseFacts reads one lease at the finalized head. found is false for a
// lease the chain does not know.
func (r *Registrar) FinalizedLeaseFacts(ctx context.Context, lease uint64) (LeaseFacts, bool, error) {
	l, found, err := r.finalizedLease(ctx, lease)
	if err != nil || !found {
		return LeaseFacts{}, found, err
	}
	return LeaseFacts{Provider: l.Provider, Consumer: l.Consumer, Active: l.State == leaseStateActive}, true, nil
}
