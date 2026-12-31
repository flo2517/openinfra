package orchestrator

// ADR-038 §7/§8 (issue #50): the on-chain SCHEDULING path.
//
// Under this path the orchestrator no longer decides which provider runs a
// workload. It builds the integer request the runtime's schedule_workload
// takes, relays it, and EXECUTES the finalized decision: the lease id and the
// provider come from pallet-scheduling's finalized storage, the capacity is
// reserved by the chain's own ledger in the same dispatch, and everything
// downstream (LEASE_PENDING -> LEASED -> DEPLOYING -> RUNNING) is the existing
// state machine, unchanged -- DEPLOYING still dispatches to whatever
// item.ProviderID says and still waits for the Agent's own confirmation
// before RUNNING (AGENTS.md).
//
// The two-flag rollback (ADR-038 §8): the chain-side flag
// (OnChainSchedulingEnabled, read from FINALIZED storage on every decision)
// and the Control-Plane-side opt-in (Worker.SetOnChainScheduler, wired from
// OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED) must BOTH be on. Either
// being off falls back to the off-chain ranker -- better to keep serving
// workloads on the proven path than to block scheduling while one switch is
// in an unexpected state. A workload the runtime cannot express (bandwidth
// requirements, an over-long zone: ADR-038 §1/§4 keep those off-chain) also
// takes the off-chain path, loudly, rather than being silently scheduled
// without the requirement.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/scheduler"
	"github.com/openinfra/network/internal/workloadapi"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
)

const (
	// onChainScheduleTimeout bounds one chain scheduling attempt (submit +
	// wait for the finalized decision). A failed dispatch leaves no storage
	// trace (see blockchainbridge.ErrScheduleNotFinalized), so this is also
	// how long a permanently unschedulable workload occupies a worker per
	// attempt; RetryPolicy bounds the number of attempts.
	onChainScheduleTimeout = 45 * time.Second

	// maxOnChainZoneLen is pallet-scheduling's MaxZoneLen (64).
	maxOnChainZoneLen = 64
)

// buildScheduleRequest converts a workload definition into the runtime's
// integer request. ok=false (with a reason) means the definition cannot be
// expressed on-chain and must be scheduled off-chain -- never silently
// dropped: the reason is logged by the caller.
func buildScheduleRequest(definition *sharedv1.WorkloadDefinition, hash [32]byte, blockTime time.Duration) (req blockchainbridge.ScheduleRequest, reason string, ok bool) {
	requirements := definition.GetRequirements()
	if requirements == nil {
		return req, "the workload has no resource requirements", false
	}
	if bandwidth := requirements.GetBandwidth(); bandwidth != nil && (bandwidth.IngressMbps > 0 || bandwidth.EgressMbps > 0) {
		// ADR-038 §4: bandwidth is deliberately not an on-chain fact.
		return req, "bandwidth requirements are scheduled off-chain (ADR-038 §4)", false
	}
	constraints := definition.GetConstraints()
	if len(constraints.GetRequiredZone()) > maxOnChainZoneLen {
		return req, fmt.Sprintf("required zone is %d bytes, the on-chain bound is %d", len(constraints.GetRequiredZone()), maxOnChainZoneLen), false
	}
	millicores := workloadapi.CPUCoresToMillicores(requirements.Cpu)
	if millicores < 0 || millicores > int64(^uint32(0)) || requirements.RamMb < 0 || requirements.StorageGb < 0 {
		return req, "a resource requirement is outside the on-chain integer ranges", false
	}
	minBps, minOK := minReputationBps(constraints.GetMinReputation())
	if !minOK {
		return req, "min_reputation is outside the on-chain 0..10000 bps range", false
	}
	if definition.DurationSeconds <= 0 {
		return req, "the workload has no positive duration", false
	}
	duration := uint32((time.Duration(definition.DurationSeconds)*time.Second + blockTime - 1) / blockTime)
	if duration == 0 {
		return req, "the workload duration rounds to zero blocks", false
	}
	gpus := requirements.GetGpuCount()
	if gpus < 0 || gpus > workloadapi.MaxGPUsPerWorkload {
		return req, "the GPU count is outside the on-chain range", false
	}
	profile := int32(definition.Profile)
	if profile < 0 || profile > 255 {
		return req, "the workload profile is outside the on-chain u8 range", false
	}
	return blockchainbridge.ScheduleRequest{
		WorkloadIDHash:   hash,
		Profile:          uint8(profile),
		CPUMillicores:    uint32(millicores),
		RAMMB:            uint64(requirements.RamMb),
		StorageGB:        uint64(requirements.StorageGb),
		GPUCount:         uint8(gpus),
		RequiredZone:     constraints.GetRequiredZone(),
		MinReputationBps: minBps,
		RequiresVM:       constraints.GetRequiresVm(),
		DurationBlocks:   duration,
	}, "", true
}

// minReputationBps converts WorkloadConstraints.min_reputation (rank.go's
// 0..MaxReputationScore scale) to the runtime's basis points, with the SAME
// truncation rank.go applies (uint32(MinReputation) * 10_000 / Max) so the
// two paths agree on every floor -- the scoring-parity vectors pin the
// runtime half of this contract.
func minReputationBps(minReputation float32) (uint16, bool) {
	if minReputation <= 0 {
		return 0, true
	}
	if minReputation > scheduler.DefaultMaxReputationScore {
		return 0, false
	}
	bps := uint32(minReputation) * 10_000 / scheduler.DefaultMaxReputationScore
	return uint16(bps), true
}

// providerIDFromAccount derives the Postgres/dashboard provider id from the
// chain account (the Agent's Ed25519 key): hex(sha256(public key)), the same
// derivation agentmanager verifies against the Agent's own identity.
func providerIDFromAccount(account [32]byte) string {
	digest := sha256.Sum256(account[:])
	return hex.EncodeToString(digest[:])
}

// scheduleOnChain runs the on-chain SCHEDULING step. handled=false means
// "take the off-chain path" (either flag off, or a request the runtime cannot
// express); handled=true means this call produced the state transition or
// the retry and err is its result.
func (w *Worker) scheduleOnChain(ctx context.Context, item workloadapi.Workload, definition *sharedv1.WorkloadDefinition) (handled bool, err error) {
	if w.onChain == nil {
		return false, nil
	}
	enabled, flagErr := w.onChain.OnChainSchedulingEnabled(ctx)
	if flagErr != nil {
		// The chain is the authority for this step and we cannot reach it:
		// retry (bounded) rather than silently placing off-chain behind the
		// chain's back while its flag state is unknown.
		return true, w.retry(ctx, item, "CHAIN_UNAVAILABLE", flagErr)
	}
	if !enabled {
		return false, nil
	}
	hash := canonicalResourceHash(item.Definition, item.Image)
	request, reason, ok := buildScheduleRequest(definition, hash, w.blockTime)
	if !ok {
		slog.Warn("workload cannot be scheduled on-chain; using the off-chain scheduler", "workload_id", item.WorkloadID, "reason", reason)
		return false, nil
	}

	// Written before anything is sent: a stop or the last retry can end the
	// workload while its order is under way, and the janitor then looks for the
	// lease. A workload already stopped is refused here, and nothing is sent.
	if err := w.store.MarkChainOrderSent(ctx, item); err != nil {
		if errors.Is(err, workloadapi.ErrConflict) {
			return true, err
		}
		return true, w.retry(ctx, item, "ORDER_NOT_RECORDED", err)
	}
	scheduleCtx, cancel := context.WithTimeout(ctx, onChainScheduleTimeout)
	defer cancel()
	decision, err := w.onChain.ScheduleWorkload(scheduleCtx, request)
	switch {
	case errors.Is(err, blockchainbridge.ErrOnChainSchedulingDisabled):
		// The flag flipped between our read and the call: fall back.
		return false, nil
	case errors.Is(err, blockchainbridge.ErrWorkloadIDTaken):
		return true, w.retry(ctx, item, "WORKLOAD_ID_TAKEN", err)
	case errors.Is(err, blockchainbridge.ErrScheduleNotFinalized):
		// Most often: no eligible provider (the on-chain NO_CAPACITY). The
		// cause is not observable from storage; the retry policy bounds it.
		if request.GPUCount > 0 {
			return true, w.retry(ctx, item, "NO_GPU_CAPACITY", fmt.Errorf("no provider offers %d free GPU(s) with the other requirements: %w", request.GPUCount, err))
		}
		return true, w.retry(ctx, item, "NO_CAPACITY", err)
	case err != nil:
		return true, w.retry(ctx, item, "ONCHAIN_SCHEDULE_FAILED", err)
	}

	providerID := providerIDFromAccount(decision.Provider)
	slog.Info("on-chain scheduling decision",
		"workload_id", item.WorkloadID,
		"lease_id", decision.LeaseID,
		"provider_id", providerID,
		"finalized_block", hex.EncodeToString(decision.FinalizedBlockHash),
		"finalized_block_number", decision.FinalizedBlockNumber)
	// A workloadapi.ErrConflict here means this worker lost its claim while
	// the chain call was in flight. Not a failure: the decision is on-chain
	// and idempotent, so the next claimant replays the identical answer.
	// Any other error (for example a decision naming a provider this store
	// does not know) goes through the bounded retry policy.
	err = w.store.AssignOnChainLease(ctx, item, providerID, decision.LeaseID, hash)
	if err != nil && !errors.Is(err, workloadapi.ErrConflict) {
		return true, w.retry(ctx, item, "ONCHAIN_ASSIGN_FAILED", err)
	}
	return true, err
}
