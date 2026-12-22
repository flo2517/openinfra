package blockchainbridge

// pallet-escrow refuses every settlement while the protocol fee is not zero and
// no treasury account is set (ADR-030, fail closed). The fee defaults to 100
// basis points and the account to unset, so a new chain cannot pay a provider
// until someone calls set_treasury_account. This file reads the account and sets
// it on a development chain.

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"
)

const setTreasuryAccountCallIndex = 7

// TreasuryState is the treasury account at a finalized head.
type TreasuryState struct {
	// Account is nil while none is set.
	Account []byte
	Head    string
}

func escrowValueStorageKey(item string) string {
	key := append(twox128([]byte("Escrow")), twox128([]byte(item))...)
	return "0x" + hex.EncodeToString(key)
}

// ReadTreasuryState reads the treasury account at the finalized head.
func ReadTreasuryState(ctx context.Context, rpc *RPCClient) (TreasuryState, error) {
	head, err := rpc.FinalizedHead(ctx)
	if err != nil {
		return TreasuryState{}, err
	}
	state := TreasuryState{Head: head}
	account, found, err := rpc.Storage(ctx, escrowValueStorageKey("TreasuryAccount"), head)
	if err != nil {
		return TreasuryState{}, err
	}
	if found {
		if len(account) != 32 {
			return TreasuryState{}, fmt.Errorf("escrow TreasuryAccount is %d bytes, want 32", len(account))
		}
		state.Account = account
	}
	return state, nil
}

func encodeSetTreasuryAccountCall(account [32]byte) []byte {
	return append([]byte{escrowPalletIndex, setTreasuryAccountCallIndex}, account[:]...)
}

// EnsureTreasuryAccount sets the treasury account when none is set, through
// sudo, and returns once finalized storage carries one. An account already set
// is left as it is and reported with alreadySet true.
func (r *Registrar) EnsureTreasuryAccount(ctx context.Context, account [32]byte) (bool, TreasuryState, error) {
	if err := r.lock(ctx); err != nil {
		return false, TreasuryState{}, err
	}
	defer r.mu.Unlock()

	state, err := ReadTreasuryState(ctx, r.rpc)
	if err != nil {
		return false, TreasuryState{}, err
	}
	if state.Account != nil {
		return true, state, nil
	}
	version, err := r.rpc.RuntimeVersion(ctx)
	if err != nil {
		return false, TreasuryState{}, err
	}
	if version.SpecVersion != supportedSpecVersion || version.TransactionVersion != supportedTransactionVersion {
		return false, TreasuryState{}, fmt.Errorf("unsupported runtime version spec=%d transaction=%d", version.SpecVersion, version.TransactionVersion)
	}
	genesisHex, err := r.rpc.BlockHash(ctx, 0)
	if err != nil {
		return false, TreasuryState{}, err
	}
	genesis, err := fixedHash(genesisHex)
	if err != nil {
		return false, TreasuryState{}, fmt.Errorf("decode genesis hash: %w", err)
	}
	nonce, err := r.finalizedAccountNonce(ctx)
	if err != nil {
		return false, TreasuryState{}, err
	}
	call := append([]byte{sudoPalletIndex, sudoCallIndex}, encodeSetTreasuryAccountCall(account)...)
	if _, err := r.submitSigned(ctx, call, nonce, version, genesis); err != nil {
		return false, TreasuryState{}, fmt.Errorf("submit sudo(Escrow.set_treasury_account): %w", err)
	}
	for {
		state, err = ReadTreasuryState(ctx, r.rpc)
		if err != nil {
			return false, TreasuryState{}, err
		}
		if state.Account != nil {
			return false, state, nil
		}
		select {
		case <-ctx.Done():
			return false, TreasuryState{}, fmt.Errorf("no treasury account in finalized storage at head %s: %w", state.Head, ctx.Err())
		case <-time.After(r.pollInterval):
		}
	}
}
