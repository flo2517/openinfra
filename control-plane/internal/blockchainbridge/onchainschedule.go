package blockchainbridge

// ADR-038 §7 (issue #50): the bridge's side of "the Control Plane asks the
// chain who runs this workload".
//
// pallet-scheduling's schedule_workload is a pure function of finalized
// chain state: the caller supplies WHAT the workload needs, the runtime
// computes WHICH provider. The Control Plane's bridge account is one relayer
// among arbitrarily many possible ones (ADR-038 §2: any signed account gets
// the identical answer) -- it submits the call in the custodial v1 shape
// (spec_version 1: the workload_id_hash is worker.go's
// canonicalResourceHash, no encryption-key eligibility rule, no mailbox
// delivery; ADR-045's tenant-signed v2 path is the tenant's own client,
// pkg/tenantclient) and then READS the decision back from FINALIZED
// storage. It never chooses, biases or overrides the provider: the lease
// it goes on to activate and dispatch against is the one the chain named.
//
// What this file deliberately does NOT do, stated rather than implied:
//
//   - It does not learn WHY a call failed. A dispatch error
//     (NoEligibleProvider, WorkloadIdTaken, ...) leaves no storage trace, and
//     decoding System::Events needs the runtime metadata this bridge does not
//     carry. A decision that never reaches finalized storage within the
//     caller's deadline is reported as ErrScheduleNotFinalized; the worker's
//     bounded retry policy (issue #138) turns a permanent failure into a
//     FAILED workload, and every re-submission is idempotent on-chain (a
//     replay by the same consumer is an Ok no-op returning the first
//     decision). The cost of that honesty is one wasted fee per failed
//     attempt, paid by the bridge account.
//   - It does not touch the lease's state. schedule_workload leaves the lease
//     Created; the existing LEASE_PENDING step (EnsureLeaseCreated) finds it
//     already there, and the lease becomes Active only when its provider
//     signs activate_lease (ADR-045 Amendment 2) -- the Control Plane waits
//     for that (WaitLeaseActive), exactly as for an off-chain-scheduled lease.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	// scheduleWorkloadCallIndex is schedule_workload's EXPLICIT call index:
	// #[pallet::call_index(0)] (blockchain/pallets/scheduling/src/lib.rs).
	scheduleWorkloadCallIndex = 0

	// SpecVersionCustodialV1 is schedule_workload's `spec_version` argument
	// for the custodial path (pallet-scheduling's SPEC_VERSION_V1).
	SpecVersionCustodialV1 = 1
	// SpecVersionTenantV2 is the tenant-signed path (SPEC_VERSION_V2). The
	// bridge never submits it; the constant exists so the encoder is
	// shared and its output can be pinned against pkg/tenantclient's
	// independent encoder.
	SpecVersionTenantV2 = 2

	// maxScheduleDurationBlocks mirrors EnsureLeaseCreated's bound: the lease
	// the chain creates lives as long as the caller asks, and a zero or
	// absurd term is caller error before anything is signed.
	maxScheduleDurationBlocks = 1_000_000
)

var (
	// ErrScheduleNotFinalized reports that no scheduling decision for the
	// workload reached FINALIZED storage before the caller's deadline. It
	// covers every cause the bridge cannot tell apart (no eligible provider,
	// the call still in the pool, finality lagging) -- see the file header.
	ErrScheduleNotFinalized = errors.New("the on-chain scheduling decision did not reach finalized storage in time")
	// ErrOnChainSchedulingDisabled reports pallet-scheduling's
	// OnChainSchedulingEnabled flag being off in finalized storage: the
	// caller must use the off-chain path (ADR-038 §8) -- never a hard
	// failure of the workload.
	ErrOnChainSchedulingDisabled = errors.New("on-chain scheduling is disabled on this chain")
	// ErrWorkloadIDTaken reports the workload_id_hash already scheduled by a
	// DIFFERENT consumer (pallet-scheduling's WorkloadIdTaken): the hash
	// names one commitment exactly once, and a replay by the bridge is only
	// a replay if the bridge submitted the first call.
	ErrWorkloadIDTaken = errors.New("the workload id hash was already scheduled by a different consumer")
)

// ScheduleRequest is schedule_workload's input shape (ADR-038 §2): integer
// requirements and constraints only -- the runtime never sees a float or a
// proto. Bandwidth, latency and price are not on-chain facts (ADR-038 §1/§4)
// and have no field here by design.
type ScheduleRequest struct {
	// WorkloadIDHash is the idempotency key and binding commitment (for the
	// custodial path: the openinfra-resource-v1 hash the Control Plane
	// already computes).
	WorkloadIDHash [32]byte
	// Profile is shared.proto's WorkloadProfile value (unknown values fall
	// back to the runtime's fallback weight row, as rank.go's do).
	Profile       uint8
	CPUMillicores uint32
	RAMMB         uint64
	StorageGB     uint64
	// GPUCount is ADR-054's whole-GPU request (0 = none).
	GPUCount uint8
	// RequiredZone constrains the candidate set ("" = none); at most
	// MaxZoneLen (64) bytes on-chain.
	RequiredZone string
	// MinReputationBps is the reputation floor, 0..=10_000 (0 = none).
	MinReputationBps uint16
	RequiresVM       bool
	// DurationBlocks is the lease term in blocks.
	DurationBlocks uint32
}

// ScheduledDecision is the chain's answer, read from finalized storage.
type ScheduledDecision struct {
	LeaseID  uint64
	Provider [32]byte
	Consumer [32]byte
	// FinalizedBlockHash/Number name the finalized block the decision was
	// read from: the evidence an auditor re-runs the deterministic function
	// against (ADR-038 §6.2).
	FinalizedBlockHash   []byte
	FinalizedBlockNumber uint64
}

// EncodeScheduleWorkloadCall SCALE-encodes schedule_workload for the given
// spec_version with an EMPTY delivery argument (the custodial shape):
//
//	[19, 0] ++ workload_id_hash(32) ++ profile(1)
//	  ++ cpu_millicores(u32 LE) ram_mb(u64 LE) storage_gb(u64 LE) gpu_count(u8)
//	  ++ compact(len(zone)) zone ++ min_reputation_bps(u16 LE) ++ requires_vm(1)
//	  ++ duration(u32 LE) ++ spec_version(1) ++ delivery: compact(0)
//
// Pinned against the committed runtime-metadata fixtures and against
// pkg/tenantclient's independently written encoder by the drift tests.
func EncodeScheduleWorkloadCall(req ScheduleRequest, specVersion uint8) ([]byte, error) {
	if req.DurationBlocks == 0 || req.DurationBlocks > maxScheduleDurationBlocks {
		return nil, fmt.Errorf("schedule duration must be between 1 and %d blocks", maxScheduleDurationBlocks)
	}
	if len(req.RequiredZone) > 64 {
		return nil, fmt.Errorf("required zone is %d bytes, the on-chain bound is 64", len(req.RequiredZone))
	}
	if req.MinReputationBps > 10_000 {
		return nil, fmt.Errorf("min reputation %d bps is above the 10000 ceiling", req.MinReputationBps)
	}
	call := make([]byte, 0, 2+32+1+20+2+len(req.RequiredZone)+2+1+4+1+1)
	call = append(call, schedulingPalletIndex, scheduleWorkloadCallIndex)
	call = append(call, req.WorkloadIDHash[:]...)
	call = append(call, req.Profile)
	call = binary.LittleEndian.AppendUint32(call, req.CPUMillicores)
	call = binary.LittleEndian.AppendUint64(call, req.RAMMB)
	call = binary.LittleEndian.AppendUint64(call, req.StorageGB)
	call = append(call, req.GPUCount)
	call = append(call, CompactUint(uint64(len(req.RequiredZone)))...)
	call = append(call, req.RequiredZone...)
	call = binary.LittleEndian.AppendUint16(call, req.MinReputationBps)
	if req.RequiresVM {
		call = append(call, 1)
	} else {
		call = append(call, 0)
	}
	call = binary.LittleEndian.AppendUint32(call, req.DurationBlocks)
	call = append(call, specVersion)
	// delivery: BoundedVec<[u8; 128], 2> -- the empty vector is the "no
	// delivery" value (the custodial v1 shape), compact(0).
	call = append(call, CompactUint(0)...)
	return call, nil
}

// ScheduledWorkloadStorageKey is `pallet_scheduling::ScheduledWorkloads[hash]`.
func ScheduledWorkloadStorageKey(workloadIDHash [32]byte) string {
	return MapStorageKey("Scheduling", "ScheduledWorkloads", workloadIDHash[:])
}

// finalizedScheduledWorkload reads the forward idempotency index
// (ScheduledWorkloads[hash] = lease_id u64 LE ++ consumer 32, #291's layout)
// and, when present, the lease the decision created -- both at ONE finalized
// head, so the returned decision is internally consistent.
func (r *Registrar) finalizedScheduledWorkload(ctx context.Context, hash [32]byte) (ScheduledDecision, bool, error) {
	head, err := r.rpc.FinalizedHead(ctx)
	if err != nil {
		return ScheduledDecision{}, false, err
	}
	value, found, err := r.rpc.Storage(ctx, ScheduledWorkloadStorageKey(hash), head)
	if err != nil || !found {
		return ScheduledDecision{}, false, err
	}
	if len(value) != 40 {
		return ScheduledDecision{}, false, fmt.Errorf("ScheduledWorkloads[%x] is %d bytes, expected exactly 40 (lease_id u64 + consumer)", hash, len(value))
	}
	decision := ScheduledDecision{LeaseID: binary.LittleEndian.Uint64(value[:8])}
	copy(decision.Consumer[:], value[8:])

	// The lease is created in the same dispatch as the index entry
	// (atomicity is load-bearing, ADR-038 §2): an index entry with no lease
	// at the same finalized head is corruption, not a transient state.
	leaseValue, leaseFound, err := r.rpc.Storage(ctx, leaseStorageKey(decision.LeaseID), head)
	if err != nil {
		return ScheduledDecision{}, false, err
	}
	if !leaseFound {
		return ScheduledDecision{}, false, fmt.Errorf("ScheduledWorkloads[%x] names lease %d, which does not exist at finalized head %s", hash, decision.LeaseID, head)
	}
	if len(leaseValue) != 105 {
		return ScheduledDecision{}, false, fmt.Errorf("lease %d storage has invalid length %d", decision.LeaseID, len(leaseValue))
	}
	copy(decision.Provider[:], leaseValue[:32])
	header, err := r.rpc.HeaderAt(ctx, head)
	if err != nil {
		return ScheduledDecision{}, false, err
	}
	decision.FinalizedBlockNumber, err = header.BlockNumber()
	if err != nil {
		return ScheduledDecision{}, false, err
	}
	decision.FinalizedBlockHash, err = decodeHex(head)
	if err != nil {
		return ScheduledDecision{}, false, err
	}
	return decision, true, nil
}

// OrderLookup is what finalized storage says of one order.
type OrderLookup struct {
	// Found: the chain made a lease for this order, and this Control Plane is
	// its consumer.
	Found    bool
	LeaseID  uint64
	Provider [32]byte
	// FinalizedBlock is the block that was read.
	FinalizedBlock uint64
}

// OrderLifeBlocks is how many blocks after the finalized head it was signed at
// an order can still be included. It is the era of every transaction signed here.
const OrderLifeBlocks = mortalEraPeriod

// LookupOrder reads the chain's answer to an order that was already sent. It
// submits nothing, and it does not need the lease to still exist: the chain
// keeps the index entry when the lease is given back.
func (r *Registrar) LookupOrder(ctx context.Context, workloadIDHash [32]byte) (OrderLookup, error) {
	head, err := r.rpc.FinalizedHead(ctx)
	if err != nil {
		return OrderLookup{}, err
	}
	header, err := r.rpc.HeaderAt(ctx, head)
	if err != nil {
		return OrderLookup{}, err
	}
	block, err := header.BlockNumber()
	if err != nil {
		return OrderLookup{}, err
	}
	lookup := OrderLookup{FinalizedBlock: block}
	value, found, err := r.rpc.Storage(ctx, ScheduledWorkloadStorageKey(workloadIDHash), head)
	if err != nil || !found {
		return lookup, err
	}
	if len(value) != 40 {
		return OrderLookup{}, fmt.Errorf("ScheduledWorkloads[%x] is %d bytes, expected exactly 40 (lease_id u64 + consumer)", workloadIDHash, len(value))
	}
	account := r.Account()
	if !bytes.Equal(value[8:], account[:]) {
		// The hash belongs to another consumer, so the chain refused this order.
		return lookup, nil
	}
	lookup.Found = true
	lookup.LeaseID = binary.LittleEndian.Uint64(value[:8])
	lease, leaseFound, err := r.rpc.Storage(ctx, leaseStorageKey(lookup.LeaseID), head)
	if err != nil {
		return OrderLookup{}, err
	}
	if leaseFound {
		if len(lease) != 105 {
			return OrderLookup{}, fmt.Errorf("lease %d storage has invalid length %d", lookup.LeaseID, len(lease))
		}
		copy(lookup.Provider[:], lease[:32])
	}
	return lookup, nil
}

// OnChainSchedulingEnabled reads pallet-scheduling's rollback flag from
// finalized storage (ADR-038 §8's chain-side, authoritative switch).
func (r *Registrar) OnChainSchedulingEnabled(ctx context.Context) (bool, error) {
	state, err := ReadOnChainSchedulingEnabled(ctx, r.rpc)
	if err != nil {
		return false, err
	}
	return state.Enabled, nil
}

// ScheduleWorkload returns the chain's scheduling decision for req, only
// after it is visible in FINALIZED storage. Idempotent: a decision that
// already exists for this workload hash (same consumer) is returned without
// submitting anything; otherwise the bridge submits schedule_workload and
// polls finalized storage until the decision appears or ctx is done.
//
// Callers bound the whole operation through ctx; see the file header for why
// a failed dispatch surfaces as ErrScheduleNotFinalized rather than a named
// runtime error.
func (r *Registrar) ScheduleWorkload(ctx context.Context, req ScheduleRequest) (ScheduledDecision, error) {
	call, err := EncodeScheduleWorkloadCall(req, SpecVersionCustodialV1)
	if err != nil {
		return ScheduledDecision{}, err
	}
	if err := r.lock(ctx); err != nil {
		return ScheduledDecision{}, err
	}
	unlock := sync.OnceFunc(r.mu.Unlock)
	defer unlock()

	// Replay first: a decision already on record is the answer, whatever the
	// flag says now (the flag gates NEW decisions, ADR-038 §8).
	decision, found, err := r.finalizedScheduledWorkload(ctx, req.WorkloadIDHash)
	if err != nil {
		return ScheduledDecision{}, err
	}
	if found {
		return r.ownedDecision(decision)
	}

	enabled, err := r.OnChainSchedulingEnabled(ctx)
	if err != nil {
		return ScheduledDecision{}, err
	}
	if !enabled {
		return ScheduledDecision{}, ErrOnChainSchedulingDisabled
	}

	version, err := r.rpc.RuntimeVersion(ctx)
	if err != nil {
		return ScheduledDecision{}, err
	}
	if version.SpecVersion != supportedSpecVersion || version.TransactionVersion != supportedTransactionVersion {
		return ScheduledDecision{}, fmt.Errorf("unsupported runtime version spec=%d transaction=%d", version.SpecVersion, version.TransactionVersion)
	}
	genesisHex, err := r.rpc.BlockHash(ctx, 0)
	if err != nil {
		return ScheduledDecision{}, err
	}
	genesis, err := fixedHash(genesisHex)
	if err != nil {
		return ScheduledDecision{}, fmt.Errorf("decode genesis hash: %w", err)
	}
	if _, err := r.submitOnce(ctx, fmt.Sprintf("schedule:%x", req.WorkloadIDHash), call, version, genesis); err != nil {
		return ScheduledDecision{}, fmt.Errorf("submit schedule_workload: %w", err)
	}
	unlock()

	for {
		decision, found, err = r.finalizedScheduledWorkload(ctx, req.WorkloadIDHash)
		if err != nil {
			// The caller's deadline can fire in the middle of a poll's RPC;
			// that is the same "never finalized in time" outcome, not an
			// unrelated transport failure.
			if ctx.Err() != nil {
				return ScheduledDecision{}, fmt.Errorf("%w: %v", ErrScheduleNotFinalized, ctx.Err())
			}
			return ScheduledDecision{}, err
		}
		if found {
			return r.ownedDecision(decision)
		}
		select {
		case <-ctx.Done():
			return ScheduledDecision{}, fmt.Errorf("%w: %v", ErrScheduleNotFinalized, ctx.Err())
		case <-time.After(r.pollInterval):
		}
	}
}

// ownedDecision refuses a decision recorded for a different consumer: the
// bridge can only continue (activate, dispatch, complete) leases it owns.
func (r *Registrar) ownedDecision(decision ScheduledDecision) (ScheduledDecision, error) {
	if decision.Consumer != r.Account() {
		return ScheduledDecision{}, ErrWorkloadIDTaken
	}
	return decision, nil
}
