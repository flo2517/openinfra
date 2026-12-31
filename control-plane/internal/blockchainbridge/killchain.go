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
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
)

const (
	// rewardsPalletIndex is pallet_openinfra_rewards' construct_runtime index
	// (blockchain/runtime/src/lib.rs, #[runtime::pallet_index(14)]).
	rewardsPalletIndex = 14
	// settleProviderRewardCallIndex is the pallet's own call_index for
	// settle_provider_reward (ADR-047 Amendment 2; registrar.go notes it as 2).
	settleProviderRewardCallIndex = 2
	// releasePayoutCallIndex is pallet-escrow's call_index for release_payout.
	releasePayoutCallIndex = 10
	// payoutReleasedEventIndex is PayoutReleased's place in pallet_escrow::Event.
	payoutReleasedEventIndex = 3
	// requestUnbondCallIndex is pallet-provider-registry's call_index for request_unbond.
	requestUnbondCallIndex = 4
	// transactionPaymentPalletIndex is pallet_transaction_payment's
	// construct_runtime index; TransactionFeePaid is its only event.
	transactionPaymentPalletIndex = 20
	transactionFeePaidEventIndex  = 0
	// defaultEscrowFeeBasisPoints is pallet-escrow's DefaultFeeBasisPoints: the
	// protocol fee while FeeBasisPoints was never written.
	defaultEscrowFeeBasisPoints = 100
	basisPointsPerUnit          = 10_000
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
// account, after the same version and genesis guard registrar.go uses.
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
	nonce, err := r.pendingAccountNonce(ctx)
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

// EncodeReleasePayoutCall encodes escrow::release_payout(lease_id), which anyone
// may send once the dispute window of a charge is over.
func EncodeReleasePayoutCall(leaseID uint64) []byte {
	return binary.LittleEndian.AppendUint64([]byte{escrowPalletIndex, releasePayoutCallIndex}, leaseID)
}

// Payout is a held charge that left the payer's reserve.
type Payout struct {
	Block uint64
	// Amount is the charge the PayoutReleased event names, protocol fee included.
	Amount uint64
	// Fee is the treasury's share of Amount, computed as the pallet's split_fee
	// does; the provider receives the rest.
	Fee uint64
	// Credited is what the provider's free balance gained in that block, plus the
	// transaction fees the provider paid in it.
	Credited uint64
}

// FinalizedPayout looks for the lease's PayoutReleased event in the finalized
// blocks from fromBlock on. found=false means there is none yet. The node must
// still hold the state of these blocks and of the one before the payout.
func FinalizedPayout(ctx context.Context, rpc *RPCClient, leaseID uint64, provider [32]byte, fromBlock uint64) (payout Payout, found bool, err error) {
	head, err := FinalizedNumber(ctx, rpc)
	if err != nil {
		return Payout{}, false, err
	}
	for number := max(fromBlock, 1); number <= head; number++ {
		hash, err := blockHashAt(ctx, rpc, number)
		if err != nil {
			return Payout{}, false, err
		}
		events, held, err := rpc.Storage(ctx, systemEventsStorageKey(), hash)
		if err != nil {
			return Payout{}, false, err
		}
		if !held {
			continue
		}
		amount, released := payoutReleasedIn(events, leaseID, provider)
		if !released {
			continue
		}
		parent, err := blockHashAt(ctx, rpc, number-1)
		if err != nil {
			return Payout{}, false, err
		}
		// The rate the block started with, which its payouts were split with.
		feeBasisPoints, err := escrowFeeBasisPointsAt(ctx, rpc, parent)
		if err != nil {
			return Payout{}, false, err
		}
		if amount > math.MaxUint64/basisPointsPerUnit {
			return Payout{}, false, fmt.Errorf("the payout of %d in block %d is too large to compute its fee", amount, number)
		}
		before, err := freeBalanceAt(ctx, rpc, provider, parent)
		if err != nil {
			return Payout{}, false, err
		}
		after, err := freeBalanceAt(ctx, rpc, provider, hash)
		if err != nil {
			return Payout{}, false, err
		}
		after += feesPaidIn(events, provider)
		if after < before {
			return Payout{}, false, fmt.Errorf("the provider's free balance fell from %d to %d in block %d, fees added back", before, after, number)
		}
		return Payout{
			Block:    number,
			Amount:   amount,
			Fee:      amount * uint64(feeBasisPoints) / basisPointsPerUnit,
			Credited: after - before,
		}, true, nil
	}
	return Payout{}, false, nil
}

func escrowFeeBasisPointsStorageKey() string {
	return "0x" + hex.EncodeToString(append(twox128([]byte("Escrow")), twox128([]byte("FeeBasisPoints"))...))
}

func escrowFeeBasisPointsAt(ctx context.Context, rpc *RPCClient, blockHash string) (uint16, error) {
	raw, held, err := rpc.Storage(ctx, escrowFeeBasisPointsStorageKey(), blockHash)
	if err != nil {
		return 0, err
	}
	if !held {
		return defaultEscrowFeeBasisPoints, nil
	}
	if len(raw) != 2 {
		return 0, fmt.Errorf("Escrow.FeeBasisPoints holds %d bytes, want 2", len(raw))
	}
	return binary.LittleEndian.Uint16(raw), nil
}

// payoutReleasedIn finds Escrow.PayoutReleased { lease_id, provider, amount } in
// an encoded System.Events. The lease and account in the pattern make a match
// by chance out of the question.
func payoutReleasedIn(events []byte, leaseID uint64, provider [32]byte) (uint64, bool) {
	pattern := binary.LittleEndian.AppendUint64([]byte{escrowPalletIndex, payoutReleasedEventIndex}, leaseID)
	pattern = append(pattern, provider[:]...)
	_, rest, found := bytes.Cut(events, pattern)
	if !found || len(rest) < 8 {
		return 0, false
	}
	return binary.LittleEndian.Uint64(rest), true
}

// feesPaidIn sums TransactionPayment.TransactionFeePaid { who, actual_fee, tip }
// for who; actual_fee includes the tip.
func feesPaidIn(events []byte, who [32]byte) uint64 {
	pattern := append([]byte{transactionPaymentPalletIndex, transactionFeePaidEventIndex}, who[:]...)
	var total uint64
	for {
		_, rest, found := bytes.Cut(events, pattern)
		if !found || len(rest) < 8 {
			return total
		}
		total += binary.LittleEndian.Uint64(rest)
		events = rest
	}
}

// EncodeRequestUnbondCall encodes provider_registry::request_unbond(), which a provider sends for itself.
func EncodeRequestUnbondCall() []byte {
	return []byte{providerRegistryPalletIndex, requestUnbondCallIndex}
}

// ReadProviderState describes a provider in one line: its finalized status and bond, and the next nonce of its
// account, pending transactions counted. found is false when the provider has no record.
func ReadProviderState(ctx context.Context, rpc *RPCClient, provider [32]byte) (line string, found bool, err error) {
	status, found, err := ReadFinalizedProviderStatus(ctx, rpc, provider)
	if err != nil || !found {
		return "", found, err
	}
	head, err := rpc.FinalizedHead(ctx)
	if err != nil {
		return "", false, err
	}
	value, bonded, err := rpc.Storage(ctx, providerBondStorageKey(provider), head)
	if err != nil {
		return "", false, err
	}
	bond := "none"
	if bonded {
		if bond, err = describeBond(value); err != nil {
			return "", false, err
		}
	}
	nonce, err := rpc.AccountNextIndex(ctx, SS58Account(provider))
	if err != nil {
		return "", false, err
	}
	return fmt.Sprintf("status=%s bond=%s nonce=%d", ProviderStatusName(status), bond, nonce), true, nil
}

// describeBond reads a ProviderBonds value: the stake (u64) and its status, 0 for Active, 1 for Exiting with the
// block (u32) from which the bond can be withdrawn.
func describeBond(value []byte) (string, error) {
	switch {
	case len(value) == 9 && value[8] == 0:
		return fmt.Sprintf("active:%d", binary.LittleEndian.Uint64(value)), nil
	case len(value) == 13 && value[8] == 1:
		return fmt.Sprintf("exiting:%d:%d", binary.LittleEndian.Uint64(value), binary.LittleEndian.Uint32(value[9:])), nil
	default:
		return "", fmt.Errorf("ProviderBonds value %x is not a bond this tool knows", value)
	}
}
