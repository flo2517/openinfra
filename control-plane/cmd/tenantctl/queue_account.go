package main

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/pkg/tenantclient"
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

// rotatedOnChainCheck returns the chain's answer to "was the wallet's key rotated in for an account?", for a command
// that has a chain (--replicas-file). Without a chain it returns nil: the rotation marker is then the only answer.
func rotatedOnChainCheck(f *queueFlags) func() (bool, error) {
	if f.signChainURL == "" {
		return nil
	}
	return func() (bool, error) {
		seed, err := loadWalletSeed(f.wallet)
		if err != nil {
			return false, fmt.Errorf("wallet: %w", err)
		}
		defer zeroBytes(seed)
		key := ed25519.NewKeyFromSeed(seed)
		genesis, err := queueHex32("--genesis-hex", f.genesisHex)
		if err != nil {
			return false, err
		}
		if err := checkStoredGenesis(f.wallet, genesis, f.acceptGenesis); err != nil {
			return false, err
		}
		acct, _, err := chainSigningAccount(f.signChainURL, genesis, key)
		if err != nil {
			return false, err
		}
		var walletPub [32]byte
		copy(walletPub[:], key.Public().(ed25519.PublicKey))
		return acct != walletPub, nil
	}
}

// chainSigningAccount reads the finalized chain at --chain-rpc and returns the account and the key in force for the
// wallet key. It checks the chain's genesis first, as the other commands do, and refuses when the chain cannot be read.
func chainSigningAccount(chainURL string, genesis [32]byte, key ed25519.PrivateKey) (account, inForce [32]byte, err error) {
	if err := checkChainFlag(chainURL, false); err != nil {
		return account, inForce, err
	}
	endpoints, err := tenantclient.ParseEndpoints(chainURL)
	if err != nil {
		return account, inForce, fmt.Errorf("--chain-rpc: %w", err)
	}
	if err := checkRPCGenesis(queueregistry.NewHTTPRPC(endpoints[0]), genesis); err != nil {
		return account, inForce, err
	}
	rpc, err := blockchainbridge.NewRPCClient(endpoints[0], &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		return account, inForce, err
	}
	reg, err := blockchainbridge.NewReadOnlyRegistrar(rpc)
	if err != nil {
		return account, inForce, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	head, err := reg.ReadHead(ctx)
	if err != nil {
		return account, inForce, fmt.Errorf("the chain cannot be read; not sending: %w", err)
	}
	var walletPub [32]byte
	copy(walletPub[:], key.Public().(ed25519.PublicKey))
	return signingAccount(ctx, reg, head, walletPub)
}
