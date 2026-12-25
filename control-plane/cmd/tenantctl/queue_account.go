package main

import (
	"context"
	"fmt"
)

// rotationReads is what the client needs from the finalized chain to sign for its account: the identity a key was
// rotated in for, and the key in force for an account.
type rotationReads interface {
	IdentityOfKeyAt(ctx context.Context, head string, key [32]byte) ([32]byte, bool, error)
	PresentKeyAt(ctx context.Context, head string, account [32]byte) ([32]byte, error)
}

// signingAccount returns the account a wallet key signs for and the key in force for it, at head. A key rotated in
// for an identity signs for that identity; any other key signs for itself. An unreadable chain is an error: the
// caller refuses before sending, and never falls back to the wallet key as the account.
func signingAccount(ctx context.Context, chain rotationReads, head string, walletKey [32]byte) (account, inForce [32]byte, err error) {
	identity, rotated, err := chain.IdentityOfKeyAt(ctx, head, walletKey)
	if err != nil {
		return account, inForce, fmt.Errorf("the chain cannot say which account this key signs for; not sending: %w", err)
	}
	account = walletKey
	if rotated {
		account = identity
	}
	inForce, err = chain.PresentKeyAt(ctx, head, account)
	if err != nil {
		return account, inForce, fmt.Errorf("the key in force for the account cannot be read; not sending: %w", err)
	}
	return account, inForce, nil
}
