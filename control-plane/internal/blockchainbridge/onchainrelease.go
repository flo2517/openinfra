package blockchainbridge

// ADR-038 §2 (issue #50, acceptance test 5 "a provider disappearing between
// decision and deployment"): the capacity a workload's on-chain scheduling
// decision reserved must come back when the workload will never run.
//
// schedule_workload commits the provider's capacity atomically with the
// lease. If the deployment then fails for good (the retry cap ends the
// workload FAILED), nothing on-chain changes by itself -- the reservation
// would leak until the lease expires. pallet-scheduling's
// abandon_unstarted_lease is the PERMISSIONLESS release: callable by anyone
// once DeploymentTimeout blocks have passed since scheduling, provided no
// deployment was ever confirmed. This file is the bridge's side of calling it
// for the Control Plane's own failed workloads (the orchestrator's janitor).
// Being permissionless, nothing here is privileged: a third party watching
// the chain could do the same, which is the point.
//
// The outcome vocabulary is deliberately explicit, because every row needs a
// different reaction from the janitor.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

const (
	// abandonUnstartedLeaseCallIndex is abandon_unstarted_lease's EXPLICIT
	// call index: #[pallet::call_index(1)]
	// (blockchain/pallets/scheduling/src/lib.rs).
	abandonUnstartedLeaseCallIndex = 1

	// cancelUnstartedLeaseCallIndex is cancel_unstarted_lease's EXPLICIT call
	// index: #[pallet::call_index(6)] (blockchain/pallets/scheduling/src/lib.rs).
	cancelUnstartedLeaseCallIndex = 6

	// cancelFeeWindowBlocks mirrors the runtime's CancelFeeWindow, 10 * MINUTES
	// at BLOCK_TIME_MS 3000 (blockchain/runtime/src/lib.rs). A cancel after the
	// window returns the whole base deposit; before it the chain burns part of it.
	cancelFeeWindowBlocks = 200

	// deploymentTimeoutBlocks mirrors the runtime's DeploymentTimeout
	// (blockchain/runtime/src/lib.rs, parameter_types!): the blocks after
	// scheduling_at that must pass before a lease is abandonable. It is only
	// a PRE-CHECK -- it spares a doomed submission (a failed abandon keeps
	// its fee, ADR-046 §2); the runtime remains the authority. Pinned by a
	// source drift test.
	deploymentTimeoutBlocks = 4096

	// scheduledLeaseRecordLen is the SCALE length of pallet-scheduling's
	// SchedulingRecord: workload_id_hash(32) + provider(32) + cpu u32 +
	// ram u64 + storage u64 + scheduled_at u32.
	scheduledLeaseRecordLen = 32 + 32 + 4 + 8 + 8 + 4
)

// ReleaseOutcome is what ReleaseUnstartedLease found or did.
type ReleaseOutcome int

const (
	// ReleaseAlreadyGone: no scheduling record exists at the finalized head
	// (abandoned already -- by the Agent, a third party, or an earlier
	// sweep). Nothing to do; the janitor may mark the workload done.
	ReleaseAlreadyGone ReleaseOutcome = iota + 1
	// ReleaseDeploymentConfirmed: a deployment WAS confirmed for the lease,
	// so it is not abandonable (the capacity is released by the lease's own
	// terminal hook when it ends). Not the janitor's to touch; mark done.
	ReleaseDeploymentConfirmed
	// ReleaseNotYetDue: the deployment timeout has not elapsed at the
	// finalized head. Retry on a later sweep. ReleaseResult.BlocksRemaining
	// says how long.
	ReleaseNotYetDue
	// ReleaseReleased: the abandon landed -- the scheduling record is gone
	// from FINALIZED storage and the capacity is back in the ledger.
	ReleaseReleased
	// ReleaseLeaseStarted: the lease is no longer Created (Active, Completed,
	// Expired or Disputed). Only a Created lease can be cancelled or abandoned,
	// so nothing is submitted here: EndStoppedLease decides how it ends.
	ReleaseLeaseStarted
)

func (o ReleaseOutcome) String() string {
	switch o {
	case ReleaseAlreadyGone:
		return "already-gone"
	case ReleaseDeploymentConfirmed:
		return "deployment-confirmed"
	case ReleaseNotYetDue:
		return "not-yet-due"
	case ReleaseReleased:
		return "released"
	case ReleaseLeaseStarted:
		return "lease-started"
	default:
		return fmt.Sprintf("unknown(%d)", int(o))
	}
}

// Done reports whether the janitor is finished with the lease (no later
// sweep can change anything).
func (o ReleaseOutcome) Done() bool { return o != ReleaseNotYetDue && o != ReleaseLeaseStarted }

// ReleaseResult carries the outcome and, for ReleaseNotYetDue, the wait.
type ReleaseResult struct {
	Outcome         ReleaseOutcome
	BlocksRemaining uint64
}

// ErrReleaseNotFinalized reports an abandon that was submitted but whose
// effect did not reach finalized storage before the caller's deadline (a
// dispatch that failed leaves the record in place). The janitor retries on a
// later sweep; the pre-checks make a repeated failure rare.
var ErrReleaseNotFinalized = errors.New("the on-chain release did not reach finalized storage in time")

// scheduledLeaseRecord is the part of one pallet-scheduling
// ScheduledLeases[lease_id] entry the release path needs.
type scheduledLeaseRecord struct {
	provider    [32]byte
	scheduledAt uint32
}

// finalizedReleaseState reads, at ONE finalized head, the scheduling record,
// the deploy-confirmation marker and the head's block number.
func (r *Registrar) finalizedReleaseState(ctx context.Context, leaseID uint64) (record scheduledLeaseRecord, found bool, confirmed bool, head uint64, err error) {
	headHash, err := r.rpc.FinalizedHead(ctx)
	if err != nil {
		return record, false, false, 0, err
	}
	header, err := r.rpc.HeaderAt(ctx, headHash)
	if err != nil {
		return record, false, false, 0, err
	}
	head, err = header.BlockNumber()
	if err != nil {
		return record, false, false, 0, err
	}
	value, found, err := r.rpc.Storage(ctx, ScheduledLeasesStorageKey(leaseID), headHash)
	if err != nil || !found {
		return record, false, false, head, err
	}
	if len(value) != scheduledLeaseRecordLen {
		return record, false, false, head, fmt.Errorf("ScheduledLeases[%d] is %d bytes, expected exactly %d", leaseID, len(value), scheduledLeaseRecordLen)
	}
	copy(record.provider[:], value[32:64])
	record.scheduledAt = binary.LittleEndian.Uint32(value[scheduledLeaseRecordLen-4:])

	marker, markerFound, err := r.rpc.Storage(ctx, DeployConfirmationsStorageKey(leaseID), headHash)
	if err != nil {
		return record, true, false, head, err
	}
	if markerFound {
		if len(marker) != 4 {
			return record, true, false, head, fmt.Errorf("DeployConfirmations[%d] is %d bytes, expected exactly 4", leaseID, len(marker))
		}
		confirmed = binary.LittleEndian.Uint32(marker) != 0
	}
	return record, true, confirmed, head, nil
}

// ReleaseUnstartedLease releases the capacity reserved for a lease whose
// workload will never run, if and only if the chain allows it, and reports
// exactly what it found. Idempotent and safe to call repeatedly.
func (r *Registrar) ReleaseUnstartedLease(ctx context.Context, leaseID uint64) (ReleaseResult, error) {
	if err := r.lock(ctx); err != nil {
		return ReleaseResult{}, err
	}
	defer r.mu.Unlock()

	record, found, confirmed, head, err := r.finalizedReleaseState(ctx, leaseID)
	if err != nil {
		return ReleaseResult{}, err
	}
	if !found {
		return ReleaseResult{Outcome: ReleaseAlreadyGone}, nil
	}
	if confirmed {
		return ReleaseResult{Outcome: ReleaseDeploymentConfirmed}, nil
	}
	due := uint64(record.scheduledAt) + deploymentTimeoutBlocks
	callIndex := byte(abandonUnstartedLeaseCallIndex)
	lease, leaseFound, err := r.finalizedLease(ctx, leaseID)
	if err != nil {
		return ReleaseResult{}, err
	}
	if leaseFound && lease.State != leaseStateCreated {
		return ReleaseResult{Outcome: ReleaseLeaseStarted}, nil
	}
	if leaseFound && lease.Consumer == r.Account() {
		// This Control Plane is the consumer: cancel once the fee window has
		// passed. The free abandon would wait for the deployment timeout.
		due = uint64(record.scheduledAt) + cancelFeeWindowBlocks
		callIndex = cancelUnstartedLeaseCallIndex
	}
	if head < due {
		return ReleaseResult{Outcome: ReleaseNotYetDue, BlocksRemaining: due - head}, nil
	}

	version, err := r.rpc.RuntimeVersion(ctx)
	if err != nil {
		return ReleaseResult{}, err
	}
	if version.SpecVersion != supportedSpecVersion || version.TransactionVersion != supportedTransactionVersion {
		return ReleaseResult{}, fmt.Errorf("unsupported runtime version spec=%d transaction=%d", version.SpecVersion, version.TransactionVersion)
	}
	genesisHex, err := r.rpc.BlockHash(ctx, 0)
	if err != nil {
		return ReleaseResult{}, err
	}
	genesis, err := fixedHash(genesisHex)
	if err != nil {
		return ReleaseResult{}, fmt.Errorf("decode genesis hash: %w", err)
	}
	nonce, err := r.finalizedAccountNonce(ctx)
	if err != nil {
		return ReleaseResult{}, err
	}
	call := []byte{schedulingPalletIndex, callIndex}
	call = binary.LittleEndian.AppendUint64(call, leaseID)
	if _, err := r.submitSigned(ctx, call, nonce, version, genesis); err != nil {
		return ReleaseResult{}, fmt.Errorf("submit %s: %w", unstartedCallName(callIndex), err)
	}

	for {
		_, stillThere, confirmedNow, _, err := r.finalizedReleaseState(ctx, leaseID)
		if err != nil {
			if ctx.Err() != nil {
				return ReleaseResult{}, fmt.Errorf("%w: %v", ErrReleaseNotFinalized, ctx.Err())
			}
			return ReleaseResult{}, err
		}
		if !stillThere {
			return ReleaseResult{Outcome: ReleaseReleased}, nil
		}
		if confirmedNow {
			// A deployment was confirmed between our check and the abandon:
			// the chain refused (AlreadyDeployConfirmed). Not ours to release.
			return ReleaseResult{Outcome: ReleaseDeploymentConfirmed}, nil
		}
		select {
		case <-ctx.Done():
			return ReleaseResult{}, fmt.Errorf("%w: %v", ErrReleaseNotFinalized, ctx.Err())
		case <-time.After(r.pollInterval):
		}
	}
}

// unstartedCallName names the scheduling call a release submitted, for errors.
func unstartedCallName(callIndex byte) string {
	if callIndex == cancelUnstartedLeaseCallIndex {
		return "cancel_unstarted_lease"
	}
	return "abandon_unstarted_lease"
}
