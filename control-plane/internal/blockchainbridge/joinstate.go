package blockchainbridge

import (
	"context"
	"encoding/binary"
	"fmt"
)

// JoinChainState is what the chain shows for a join at one finalized head (ADR-045 Amendment 9 §3): the account's key
// in force and counter, and whether the joining key or the account belongs to another identity or is retired.
type JoinChainState struct {
	Block           uint64
	CurrentKey      []byte // Keys::CurrentKey[account]; nil before the account's first rotation
	Rotations       uint64 // Keys::Rotations[account]
	KeyIdentity     []byte // Keys::IdentityOfKey[public_key]; nil when the key belongs to no identity
	KeyRetired      bool   // Keys::RetiredKeys[public_key] is set
	AccountIdentity []byte // Keys::IdentityOfKey[account]; nil when the account is no one's key
	AccountRetired  bool   // Keys::RetiredKeys[account] is set
	Registered      bool   // ProviderRegistry::Providers[account] exists: the account paid for its own registration
}

// FinalizedJoinState reads every join fact at one finalized head, so the facts belong together.
func (c *RPCClient) FinalizedJoinState(ctx context.Context, account, publicKey [32]byte) (JoinChainState, error) {
	ctx, cancel := context.WithTimeout(ctx, providerListTimeout)
	defer cancel()
	head, err := c.FinalizedHead(ctx)
	if err != nil {
		return JoinChainState{}, err
	}
	header, err := c.HeaderAt(ctx, head)
	if err != nil {
		return JoinChainState{}, err
	}
	block, err := parseHeight(header.Number)
	if err != nil {
		return JoinChainState{}, err
	}
	values, err := c.batchStorage(ctx, []string{
		currentKeyStorageKey(account),
		mapStorageKey("Keys", "Rotations", account),
		mapStorageKey("Keys", "IdentityOfKey", publicKey),
		mapStorageKey("Keys", "RetiredKeys", publicKey),
		mapStorageKey("Keys", "IdentityOfKey", account),
		mapStorageKey("Keys", "RetiredKeys", account),
		providerStorageKey(account),
	}, head)
	if err != nil {
		return JoinChainState{}, err
	}
	state := JoinChainState{Block: block}
	if raw := values[0]; raw != nil {
		if len(raw) != 32 {
			return JoinChainState{}, errInvalidKeyInForce
		}
		state.CurrentKey = raw
	}
	if raw := values[1]; raw != nil {
		if len(raw) != 4 {
			return JoinChainState{}, fmt.Errorf("%w: Keys.Rotations is not a u32", errInvalidKeyInForce)
		}
		state.Rotations = uint64(binary.LittleEndian.Uint32(raw))
	}
	if state.KeyIdentity, err = identityValue(values[2]); err != nil {
		return JoinChainState{}, err
	}
	state.KeyRetired = values[3] != nil
	if state.AccountIdentity, err = identityValue(values[4]); err != nil {
		return JoinChainState{}, err
	}
	state.AccountRetired = values[5] != nil
	state.Registered = values[6] != nil
	return state, nil
}

func identityValue(raw []byte) ([]byte, error) {
	if raw == nil {
		return nil, nil
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("%w: Keys.IdentityOfKey is not an account", errInvalidKeyInForce)
	}
	return raw, nil
}
