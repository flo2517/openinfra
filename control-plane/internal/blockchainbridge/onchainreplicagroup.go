package blockchainbridge

// ADR-038 Amendment 1 (ADR-056 Phase 1): the Go mirror of pallet-scheduling's
// schedule_replica_group call encoding. The runtime call is live (spec 36 added
// it; main is at spec 42). This file encodes the call and reads the group record.
// The tenant client submits groups (pkg/tenantclient's SubmitGroup, tenantctl
// schedule-group). This Control Plane bridge does not submit groups yet
// (ScheduleReplicaGroup is not wired into the orchestrator). The encoder is pinned
// by a golden vector so the layout cannot drift silently.
//
// Call layout (pallet-scheduling's #[pallet::call_index(5)]):
//
//	[19, 5] ++ group_commitment(32) ++ compact(N) ++ workload_id_hash(32)*N
//	  ++ compact(D) ++ (compact(K) ++ locator(128)*K)*D   (v1: D = 0; v2: D = N, K = 1 or 2)
//	  ++ profile(1) ++ cpu_millicores(u32 LE) ram_mb(u64 LE) storage_gb(u64 LE)
//	  ++ compact(len(zone)) zone ++ min_reputation_bps(u16 LE) ++ requires_vm(1)
//	  ++ duration(u32 LE) ++ spec_version(1)

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/blake2b"
)

const (
	// scheduleReplicaGroupCallIndex is the explicit call index (lib.rs).
	scheduleReplicaGroupCallIndex = 5
	// MaxReplicasPerGroup mirrors the runtime's MaxReplicasPerGroup (ADR-038
	// Amendment 1).
	MaxReplicasPerGroup = 8
	// maxDeliveryLocators and deliveryLocatorLen mirror pallet-scheduling's
	// MAX_DELIVERY_LOCATORS (2) and MAX_DELIVERY_LOCATOR_LEN (128).
	maxDeliveryLocators = 2
	deliveryLocatorLen  = 128
)

// ReplicaGroupRequest is one replica group. Shared holds the fields every
// replica has in common; its WorkloadIDHash is ignored (each replica has its
// own hash, in WorkloadIDHashes).
type ReplicaGroupRequest struct {
	GroupCommitment  [32]byte
	WorkloadIDHashes [][32]byte
	// Deliveries is empty for a custodial group, and holds exactly one entry
	// per replica for a tenant-signed (v2) group (ADR-038 Amendment 2). Each
	// entry is that replica's one or two locators, each exactly 128 bytes.
	Deliveries [][][]byte
	Shared     ScheduleRequest
}

// EncodeScheduleReplicaGroupCall encodes schedule_replica_group. Custodial
// groups (spec 1) carry no deliveries; tenant-signed groups (spec 2) carry one
// delivery per replica.
func EncodeScheduleReplicaGroupCall(req ReplicaGroupRequest, specVersion uint8) ([]byte, error) {
	if specVersion != SpecVersionCustodialV1 && specVersion != SpecVersionTenantV2 {
		return nil, fmt.Errorf("replica groups accept spec version 1 or 2, got %d", specVersion)
	}
	n := len(req.WorkloadIDHashes)
	if n == 0 {
		return nil, fmt.Errorf("replica group must name at least one replica")
	}
	if n > MaxReplicasPerGroup {
		return nil, fmt.Errorf("replica group has %d replicas, the on-chain bound is %d", n, MaxReplicasPerGroup)
	}
	seen := make(map[[32]byte]struct{}, n)
	for _, hash := range req.WorkloadIDHashes {
		if _, dup := seen[hash]; dup {
			return nil, fmt.Errorf("replica group names the same workload hash twice")
		}
		seen[hash] = struct{}{}
	}
	switch {
	case specVersion == SpecVersionCustodialV1 && len(req.Deliveries) != 0:
		return nil, fmt.Errorf("a custodial replica group takes no deliveries")
	case specVersion == SpecVersionTenantV2 && len(req.Deliveries) != n:
		return nil, fmt.Errorf("deliveries hold %d entries, want %d (one per replica)", len(req.Deliveries), n)
	}
	for i, locators := range req.Deliveries {
		if len(locators) == 0 {
			return nil, fmt.Errorf("replica %d has no delivery locator", i)
		}
		if len(locators) > maxDeliveryLocators {
			return nil, fmt.Errorf("a delivery holds %d locators, the on-chain bound is %d", len(locators), maxDeliveryLocators)
		}
		for _, locator := range locators {
			if len(locator) != deliveryLocatorLen {
				return nil, fmt.Errorf("a locator is %d bytes, must be exactly %d", len(locator), deliveryLocatorLen)
			}
		}
	}
	shared := req.Shared
	if shared.DurationBlocks == 0 || shared.DurationBlocks > maxScheduleDurationBlocks {
		return nil, fmt.Errorf("schedule duration must be between 1 and %d blocks", maxScheduleDurationBlocks)
	}
	if len(shared.RequiredZone) > 64 {
		return nil, fmt.Errorf("required zone is %d bytes, the on-chain bound is 64", len(shared.RequiredZone))
	}
	if shared.MinReputationBps > 10_000 {
		return nil, fmt.Errorf("min reputation %d bps is above the 10000 ceiling", shared.MinReputationBps)
	}

	call := make([]byte, 0, 2+32+1+32*n+1+4+8+8+1+1+len(shared.RequiredZone)+2+1+4+1)
	call = append(call, schedulingPalletIndex, scheduleReplicaGroupCallIndex)
	call = append(call, req.GroupCommitment[:]...)
	call = append(call, CompactUint(uint64(n))...)
	for _, hash := range req.WorkloadIDHashes {
		call = append(call, hash[:]...)
	}
	call = append(call, CompactUint(uint64(len(req.Deliveries)))...)
	for _, locators := range req.Deliveries {
		call = append(call, CompactUint(uint64(len(locators)))...)
		for _, locator := range locators {
			call = append(call, locator...)
		}
	}
	call = append(call, shared.Profile)
	call = binary.LittleEndian.AppendUint32(call, shared.CPUMillicores)
	call = binary.LittleEndian.AppendUint64(call, shared.RAMMB)
	call = binary.LittleEndian.AppendUint64(call, shared.StorageGB)
	call = append(call, shared.GPUCount)
	call = append(call, CompactUint(uint64(len(shared.RequiredZone)))...)
	call = append(call, shared.RequiredZone...)
	call = binary.LittleEndian.AppendUint16(call, shared.MinReputationBps)
	if shared.RequiresVM {
		call = append(call, 1)
	} else {
		call = append(call, 0)
	}
	call = binary.LittleEndian.AppendUint32(call, shared.DurationBlocks)
	call = append(call, specVersion)
	return call, nil
}

var (
	// ErrReplicaGroupsDisabled refuses a NEW replica-group submission while the
	// Control Plane's replica-group flag is off (the default). A group already
	// on record is still returned on replay.
	ErrReplicaGroupsDisabled = errors.New("replica-group submission is disabled on this Control Plane")
	// ErrGroupCommitmentTaken: this account already used the commitment for a
	// request that differs in at least one term (the chain refuses it too).
	ErrGroupCommitmentTaken = errors.New("the group commitment already names a different request")
)

// ReplicaGroupDecision is a group the chain placed, read from finalized
// storage: one lease per replica, in replica-index order.
type ReplicaGroupDecision struct {
	Consumer [32]byte
	// RequestHash is the chain's hash of every argument the group was placed
	// with, the commitment aside.
	RequestHash      [32]byte
	WorkloadIDHashes [][32]byte
	LeaseIDs         []uint64
	// FinalizedBlockNumber and FinalizedBlockHash name the head the group was
	// read at.
	FinalizedBlockNumber uint64
	FinalizedBlockHash   []byte
}

// ScheduledGroupStorageKey is pallet-scheduling's
// ScheduledGroups[consumer][commitment].
func ScheduledGroupStorageKey(consumer, commitment [32]byte) string {
	return DoubleMapStorageKey("Scheduling", "ScheduledGroups", consumer[:], commitment[:])
}

// replicaGroupRequestHash is the pallet's request hash: blake2-256 of the
// encoded call without its two index bytes and the 32-byte commitment.
func replicaGroupRequestHash(call []byte) [32]byte {
	return blake2b.Sum256(call[2+32:])
}

// ReplicaGroupRequestHash is the request hash the pallet records for a
// schedule_replica_group call: the record stores it, so a client can tell its
// own placement from another request that used the same group commitment.
func ReplicaGroupRequestHash(call []byte) [32]byte {
	return replicaGroupRequestHash(call)
}

// decodeScheduledGroup reads a ScheduledGroup value: request_hash(32) ++
// compact(H) ++ hash(32)*H ++ compact(L) ++ lease_id(u64 LE)*L.
func decodeScheduledGroup(value []byte) (requestHash [32]byte, hashes [][32]byte, leases []uint64, err error) {
	if len(value) < 32 {
		return requestHash, nil, nil, fmt.Errorf("ScheduledGroups value is %d bytes, too short for a request hash", len(value))
	}
	copy(requestHash[:], value[:32])
	rest := value[32:]
	count, rest, err := readCompact(rest)
	if err != nil {
		return requestHash, nil, nil, err
	}
	if uint64(len(rest)) < count*32 {
		return requestHash, nil, nil, fmt.Errorf("ScheduledGroups names %d hashes but holds fewer bytes", count)
	}
	for i := uint64(0); i < count; i++ {
		var hash [32]byte
		copy(hash[:], rest[:32])
		hashes = append(hashes, hash)
		rest = rest[32:]
	}
	count, rest, err = readCompact(rest)
	if err != nil {
		return requestHash, nil, nil, err
	}
	if uint64(len(rest)) < count*8 {
		return requestHash, nil, nil, fmt.Errorf("ScheduledGroups names %d leases but holds fewer bytes", count)
	}
	for i := uint64(0); i < count; i++ {
		leases = append(leases, binary.LittleEndian.Uint64(rest[:8]))
		rest = rest[8:]
	}
	if len(rest) != 0 {
		return requestHash, nil, nil, fmt.Errorf("ScheduledGroups value has %d bytes after its leases", len(rest))
	}
	return requestHash, hashes, leases, nil
}

// readCompact reads a SCALE compact integer in the one- and two-byte modes,
// which cover every count the bounded group uses.
func readCompact(b []byte) (uint64, []byte, error) {
	if len(b) == 0 {
		return 0, nil, errors.New("truncated compact integer")
	}
	switch b[0] & 0b11 {
	case 0b00:
		return uint64(b[0] >> 2), b[1:], nil
	case 0b01:
		if len(b) < 2 {
			return 0, nil, errors.New("truncated two-byte compact integer")
		}
		return uint64(binary.LittleEndian.Uint16(b[:2]) >> 2), b[2:], nil
	default:
		return 0, nil, errors.New("compact integer too large for a replica group")
	}
}

// EnableReplicaGroups turns NEW replica-group submissions on or off. Off by
// default; nothing in this package turns it on.
func (r *Registrar) EnableReplicaGroups(enabled bool) {
	r.mu.acquireBlocking()
	defer r.mu.Unlock()
	r.replicaGroupsEnabled = enabled
}

// finalizedScheduledGroup reads this account's ScheduledGroups[commitment] at
// the finalized head.
func (r *Registrar) finalizedScheduledGroup(ctx context.Context, commitment [32]byte) (ReplicaGroupDecision, bool, error) {
	head, err := r.rpc.FinalizedHead(ctx)
	if err != nil {
		return ReplicaGroupDecision{}, false, err
	}
	value, found, err := r.rpc.Storage(ctx, ScheduledGroupStorageKey(r.account, commitment), head)
	if err != nil || !found {
		return ReplicaGroupDecision{}, false, err
	}
	requestHash, hashes, leases, err := decodeScheduledGroup(value)
	if err != nil {
		return ReplicaGroupDecision{}, false, fmt.Errorf("ScheduledGroups[%x]: %w", commitment, err)
	}
	header, err := r.rpc.HeaderAt(ctx, head)
	if err != nil {
		return ReplicaGroupDecision{}, false, err
	}
	number, err := header.BlockNumber()
	if err != nil {
		return ReplicaGroupDecision{}, false, err
	}
	blockHash, err := decodeHex(head)
	if err != nil {
		return ReplicaGroupDecision{}, false, err
	}
	return ReplicaGroupDecision{
		Consumer:             r.account,
		RequestHash:          requestHash,
		WorkloadIDHashes:     hashes,
		LeaseIDs:             leases,
		FinalizedBlockNumber: number,
		FinalizedBlockHash:   blockHash,
	}, true, nil
}

// ScheduleReplicaGroup places a replica group through the chain. Replay first:
// a group already on record is returned with nothing submitted, whatever the
// flag says. A NEW group needs the Control Plane's flag on and the chain's
// on-chain scheduling flag on. The call is idempotent on the group commitment:
// a retried submission finds the group it placed earlier and returns it.
func (r *Registrar) ScheduleReplicaGroup(ctx context.Context, req ReplicaGroupRequest, specVersion uint8) (ReplicaGroupDecision, error) {
	call, err := EncodeScheduleReplicaGroupCall(req, specVersion)
	if err != nil {
		return ReplicaGroupDecision{}, err
	}
	if err := r.lock(ctx); err != nil {
		return ReplicaGroupDecision{}, err
	}
	defer r.mu.Unlock()

	decision, found, err := r.finalizedScheduledGroup(ctx, req.GroupCommitment)
	if err != nil {
		return ReplicaGroupDecision{}, err
	}
	if found {
		return sameGroupRequest(decision, call)
	}
	if !r.replicaGroupsEnabled {
		return ReplicaGroupDecision{}, ErrReplicaGroupsDisabled
	}
	enabled, err := r.OnChainSchedulingEnabled(ctx)
	if err != nil {
		return ReplicaGroupDecision{}, err
	}
	if !enabled {
		return ReplicaGroupDecision{}, ErrOnChainSchedulingDisabled
	}

	version, err := r.rpc.RuntimeVersion(ctx)
	if err != nil {
		return ReplicaGroupDecision{}, err
	}
	if version.SpecVersion != supportedSpecVersion || version.TransactionVersion != supportedTransactionVersion {
		return ReplicaGroupDecision{}, fmt.Errorf("unsupported runtime version spec=%d transaction=%d", version.SpecVersion, version.TransactionVersion)
	}
	genesisHex, err := r.rpc.BlockHash(ctx, 0)
	if err != nil {
		return ReplicaGroupDecision{}, err
	}
	genesis, err := fixedHash(genesisHex)
	if err != nil {
		return ReplicaGroupDecision{}, fmt.Errorf("decode genesis hash: %w", err)
	}
	nonce, err := r.pendingAccountNonce(ctx)
	if err != nil {
		return ReplicaGroupDecision{}, err
	}
	if _, err := r.submitSigned(ctx, call, nonce, version, genesis); err != nil {
		return ReplicaGroupDecision{}, fmt.Errorf("submit schedule_replica_group: %w", err)
	}

	for {
		decision, found, err = r.finalizedScheduledGroup(ctx, req.GroupCommitment)
		if err != nil {
			if ctx.Err() != nil {
				return ReplicaGroupDecision{}, fmt.Errorf("%w: %v", ErrScheduleNotFinalized, ctx.Err())
			}
			return ReplicaGroupDecision{}, err
		}
		if found {
			return sameGroupRequest(decision, call)
		}
		select {
		case <-ctx.Done():
			return ReplicaGroupDecision{}, fmt.Errorf("%w: %v", ErrScheduleNotFinalized, ctx.Err())
		case <-time.After(r.pollInterval):
		}
	}
}

// sameGroupRequest returns the recorded group if it was placed by exactly this
// call, and refuses it if any term differs.
func sameGroupRequest(decision ReplicaGroupDecision, call []byte) (ReplicaGroupDecision, error) {
	if decision.RequestHash != replicaGroupRequestHash(call) {
		return ReplicaGroupDecision{}, ErrGroupCommitmentTaken
	}
	return decision, nil
}

// DecodeScheduledGroup reads a ScheduledGroups value at the finalized head:
// the request hash, the replicas' workload hashes and the lease ids, in
// replica order.
func DecodeScheduledGroup(value []byte) (requestHash [32]byte, hashes [][32]byte, leases []uint64, err error) {
	return decodeScheduledGroup(value)
}
