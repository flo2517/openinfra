package blockchainbridge

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/blake2b"
)

// escrowErrorNames are pallet_escrow::Error's variants in source order
// (blockchain/pallets/escrow/src/lib.rs); a module error's code indexes it.
var escrowErrorNames = []string{
	"Paused", "EscrowAlreadyFunded", "EscrowBelowMinimum", "LeaseDoesNotExist",
	"InsufficientFreeBalance", "EscrowNotFound", "EscrowNotFunded", "LeaseIdMismatch",
	"MeteringSchemaVersionMismatch", "ProviderKeyNotFound", "InvalidSignature",
	"EvidenceSequenceReplay", "InvalidMeteringPeriod", "MeteringPeriodTooLong",
	"ArithmeticOverflow", "TotalBelowSettled", "ReserveAccountingInconsistent",
	"RefundWindowNotElapsed", "NotPayer", "NotPartyToEscrow", "AlreadyDisputed",
	"EscrowAlreadyDisputedOnce", "DisputeWindowElapsed", "NotDisputed", "PayoutExceedsCap",
	"PayerIsRegisteredValidator", "PayerIsBondedProvider", "FeeExceedsCap",
	"TreasuryAccountNotConfigured", "MeteringPeriodOverlap", "PayoutBelowAlreadyStreamed",
	"QuarantinedEscrowNotFound", "NotLeaseProvider", "NotLeaseConsumer", "UsageLimitsMismatch",
	"StatementNotFinal", "StatementIsFinal", "NothingToRelease", "PayoutUnderDispute",
	"LeaseNotStarted", "LeaseOver", "LeaseStillRunning", "DisputeLapsed",
	"SettledDisputeByProvider",
}

// rewardsErrorNames are pallet_openinfra_rewards::Error's variants in source order
// (blockchain/pallets/rewards/src/lib.rs).
var rewardsErrorNames = []string{
	"LeaseAlreadyRewarded", "InvalidResourceUnits", "InvalidDuration",
	"ReputationOutOfBounds", "AvailabilityOutOfBounds", "ArithmeticOverflow", "ZeroReward",
	"InsufficientPoints", "LeaseNotFound", "LeaseNotTerminal", "NotDeployConfirmed",
	"NoTerminalBlock", "NotScheduledOnChain", "EscrowNotFound", "PayerNotConsumer",
	"EscrowProviderMismatch", "EscrowNotSettledInProvidersFavour", "DisputeWindowOpen",
	"NoChargedPeriods", "NoChargedPeriodBlock",
}

// moduleErrorName names a pallet's error by its runtime index and code, for the
// pallets this package knows.
func moduleErrorName(pallet, code byte) string {
	switch {
	case pallet == governancePalletIndex && int(code) < len(governanceErrorNames):
		return "Governance." + governanceErrorNames[code]
	case pallet == escrowPalletIndex && int(code) < len(escrowErrorNames):
		return "Escrow." + escrowErrorNames[code]
	case pallet == rewardsPalletIndex && int(code) < len(rewardsErrorNames):
		return "Rewards." + rewardsErrorNames[code]
	case pallet == schedulingPalletIndex && int(code) < len(schedulingErrorNames):
		return "Scheduling." + schedulingErrorNames[code]
	case pallet == authoritiesPalletIndex && int(code) < len(authoritiesErrorNames):
		return "Authorities." + authoritiesErrorNames[code]
	}
	return fmt.Sprintf("pallet %d error %d", pallet, code)
}

// FinalizedNumber returns the finalized head's block number.
func FinalizedNumber(ctx context.Context, rpc *RPCClient) (uint64, error) {
	head, err := rpc.FinalizedHead(ctx)
	if err != nil {
		return 0, err
	}
	var header struct {
		Number string `json:"number"`
	}
	if err := rpc.call(ctx, "chain_getHeader", []any{head}, &header); err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimPrefix(header.Number, "0x"), 16, 64)
}

// ExtrinsicOutcome waits until a finalized block after sinceBlock includes the
// extrinsic whose hash is hash (blake2_256 of its encoding), then reports how it
// fared: "included in block N and succeeded", or "included in block N and
// failed: <error>". The error names a pallet error where this package knows
// the pallet, and otherwise gives the raw module index and code. It returns an
// error when ctx ends before any finalized block includes the extrinsic.
func ExtrinsicOutcome(ctx context.Context, rpc *RPCClient, hash [32]byte, sinceBlock uint64) (string, error) {
	want := hex.EncodeToString(hash[:])
	scanned := sinceBlock
	for {
		head, err := FinalizedNumber(ctx, rpc)
		if err != nil {
			return "", err
		}
		for number := scanned + 1; number <= head; number++ {
			blockHash, err := blockHashAt(ctx, rpc, number)
			if err != nil {
				return "", err
			}
			index, found, err := extrinsicIndexIn(ctx, rpc, blockHash, want)
			if err != nil {
				return "", err
			}
			if !found {
				continue
			}
			events, _, err := rpc.Storage(ctx, systemEventsStorageKey(), blockHash)
			if err != nil {
				return "", err
			}
			failure := findDispatchFailure(events, index)
			if failure == nil {
				return fmt.Sprintf("included in block %d and succeeded", number), nil
			}
			failure.block = number
			if failure.variant == dispatchErrorModule {
				return fmt.Sprintf("included in block %d and failed: %s", number, moduleErrorName(failure.pallet, failure.code)), nil
			}
			return failure.Error(), nil
		}
		scanned = head
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("not included in a finalized block before the wait ended: %w", ctx.Err())
		case <-time.After(3 * time.Second):
		}
	}
}

func blockHashAt(ctx context.Context, rpc *RPCClient, number uint64) (string, error) {
	var hash string
	if err := rpc.call(ctx, "chain_getBlockHash", []any{number}, &hash); err != nil {
		return "", err
	}
	if hash == "" {
		return "", errors.New("the node returned no hash for block " + strconv.FormatUint(number, 10))
	}
	return hash, nil
}

// extrinsicIndexIn finds the extrinsic with the given hash in a block.
func extrinsicIndexIn(ctx context.Context, rpc *RPCClient, blockHash, want string) (uint32, bool, error) {
	var block struct {
		Block struct {
			Extrinsics []string `json:"extrinsics"`
		} `json:"block"`
	}
	if err := rpc.call(ctx, "chain_getBlock", []any{blockHash}, &block); err != nil {
		return 0, false, err
	}
	for index, ext := range block.Block.Extrinsics {
		encoded, err := hex.DecodeString(strings.TrimPrefix(ext, "0x"))
		if err != nil {
			return 0, false, fmt.Errorf("block extrinsic %d is not hex: %w", index, err)
		}
		sum := blake2b.Sum256(encoded)
		if hex.EncodeToString(sum[:]) == want {
			return uint32(index), true, nil
		}
	}
	return 0, false, nil
}
