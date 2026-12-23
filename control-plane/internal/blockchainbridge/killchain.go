package blockchainbridge

// Kill-test helpers (ADR-043 §2 rows K6 and K7, issue #338, ADR-047 slice 5).
//
// These are the chain-side calls a relayer makes with no Control Plane
// running: settle_provider_reward (ADR-047 §4, permissionless) and
// complete_and_payout (ADR-029 §4.2, permissionless relay of a provider-signed
// MeteringSummary). They reuse the registrar's signed-submission path, so the
// runtime version guard and the nonce read stay the same as the bridge's.
// Test drivers call them from control-plane/cmd/killchain; the Control Plane
// itself does not use them.

import (
	"context"
	"encoding/binary"
	"fmt"
)

const (
	// rewardsPalletIndex is pallet_openinfra_rewards' construct_runtime index
	// (blockchain/runtime/src/lib.rs, #[runtime::pallet_index(14)]).
	rewardsPalletIndex = 14
	// settleProviderRewardCallIndex is the pallet's own call_index for
	// settle_provider_reward (ADR-047 Amendment 2; registrar.go notes it as 2).
	settleProviderRewardCallIndex = 2
)

// EncodeSettleProviderRewardCall encodes rewards::settle_provider_reward(lease_id).
// LeaseId is a u64 (blockchain/pallets/lease), so it is 8 little-endian bytes.
func EncodeSettleProviderRewardCall(leaseID uint64) []byte {
	call := make([]byte, 2, 10)
	call[0] = rewardsPalletIndex
	call[1] = settleProviderRewardCallIndex
	var lease [8]byte
	binary.LittleEndian.PutUint64(lease[:], leaseID)
	return append(call, lease[:]...)
}

// SubmitCall signs and submits an already-encoded call from the registrar's
// account, after the same version and genesis guard the settlement relay uses.
// It returns the extrinsic hash. Inclusion is not awaited here; callers poll
// the chain state they expect the call to change.
func (r *Registrar) SubmitCall(ctx context.Context, call []byte) ([32]byte, error) {
	if err := r.lock(ctx); err != nil {
		return [32]byte{}, err
	}
	defer r.mu.Unlock()

	version, err := r.rpc.RuntimeVersion(ctx)
	if err != nil {
		return [32]byte{}, err
	}
	if version.SpecVersion != supportedSpecVersion || version.TransactionVersion != supportedTransactionVersion {
		return [32]byte{}, fmt.Errorf("unsupported runtime version spec=%d transaction=%d", version.SpecVersion, version.TransactionVersion)
	}
	genesisHex, err := r.rpc.BlockHash(ctx, 0)
	if err != nil {
		return [32]byte{}, err
	}
	genesis, err := fixedHash(genesisHex)
	if err != nil {
		return [32]byte{}, err
	}
	nonce, err := r.finalizedAccountNonce(ctx)
	if err != nil {
		return [32]byte{}, err
	}
	return r.submitSigned(ctx, call, nonce, version, genesis)
}

// SubmitCallAndWait submits an encoded call from the registrar's account and waits
// for its inclusion. A call that is included and fails returns the pallet's error
// by name (for example DisputeWindowOpen), which a caller must not read as success.
func (r *Registrar) SubmitCallAndWait(ctx context.Context, call []byte) (Included, error) {
	return r.submitIncluded(ctx, call, false)
}

// FinalizedEscrowState returns the finalized escrow state name for a lease
// ("Funded", "Settled", ...) and whether an escrow record exists.
func (r *Registrar) FinalizedEscrowState(ctx context.Context, leaseID uint64) (string, bool, error) {
	escrow, found, err := r.finalizedEscrow(ctx, leaseID)
	if err != nil || !found {
		return "", found, err
	}
	return escrow.stateName(), true, nil
}
