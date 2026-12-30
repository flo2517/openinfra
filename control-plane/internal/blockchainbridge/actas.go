package blockchainbridge

import (
	"context"
	"fmt"
)

// ActingAccount is the account a signing key acts for at the finalized head: the identity the key was rotated in for
// (Keys.IdentityOfKey), or the key itself when it was never rotated in. A key that is not the account's present key
// (Keys.CurrentKey) is refused with ErrNotPresentKey, so a rotated-out key signs nothing.
func ActingAccount(ctx context.Context, rpc *RPCClient, key [32]byte) ([32]byte, error) {
	head, err := rpc.FinalizedHead(ctx)
	if err != nil {
		return key, err
	}
	return ActingAccountAt(ctx, rpc, key, head)
}

// ActingAccountAt is ActingAccount at the finalized head the caller pinned, so that a read of another object at the
// same head describes the same block as this key's account.
func ActingAccountAt(ctx context.Context, rpc *RPCClient, key [32]byte, head string) ([32]byte, error) {
	account := key
	identity, found, err := rpc.Storage(ctx, MapStorageKey("Keys", "IdentityOfKey", key[:]), head)
	if err != nil {
		return account, err
	}
	if found {
		if len(identity) != 32 {
			return account, fmt.Errorf("Keys.IdentityOfKey is %d bytes, want 32", len(identity))
		}
		copy(account[:], identity)
	}
	present := account
	current, found, err := rpc.Storage(ctx, MapStorageKey("Keys", "CurrentKey", account[:]), head)
	if err != nil {
		return account, err
	}
	if found {
		if len(current) != 32 {
			return account, fmt.Errorf("Keys.CurrentKey is %d bytes, want 32", len(current))
		}
		copy(present[:], current)
	}
	if present != key {
		return account, ErrNotPresentKey
	}
	return account, nil
}

// ActAsCall wraps call so that the key which signs it acts for account: Keys.act_as(account, call). Every call is
// wrapped, a transfer too: unwrapped, it would move the key's own balance instead of the account's.
func ActAsCall(account [32]byte, call []byte) []byte {
	wrapped := []byte{keysPalletIndex, keysActAsCallIndex}
	wrapped = append(wrapped, account[:]...)
	return append(wrapped, call...)
}
