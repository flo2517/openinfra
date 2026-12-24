package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/networkvalidator"
	"github.com/openinfra/network/internal/storagevalidator"
	"github.com/openinfra/network/pkg/storagechallenge"
)

// startStorageChallenge turns the blob challenge of ADR-080 on when the
// operator set VALIDATOR_STORAGE_LISTEN and VALIDATOR_STORAGE_SERVICE_ADDRESS:
// it serves the listener storage nodes dial and records its public address on
// chain. With neither set it returns nil, and storage is challenged as before.
func startStorageChallenge(ctx context.Context, chain *blockchainbridge.RPCClient, registrar *blockchainbridge.Registrar) (*networkvalidator.StorageChallenger, error) {
	listen, address := os.Getenv("VALIDATOR_STORAGE_LISTEN"), os.Getenv("VALIDATOR_STORAGE_SERVICE_ADDRESS")
	if listen == "" && address == "" {
		return nil, nil
	}
	if listen == "" || address == "" {
		return nil, errors.New("VALIDATOR_STORAGE_LISTEN and VALIDATOR_STORAGE_SERVICE_ADDRESS go together")
	}
	genesisHex, err := chain.BlockHash(ctx, 0)
	if err != nil {
		return nil, fmt.Errorf("read the chain genesis: %w", err)
	}
	genesis, err := hex.DecodeString(strings.TrimPrefix(genesisHex, "0x"))
	if err != nil || len(genesis) != 32 {
		return nil, fmt.Errorf("the chain genesis %q is not a 32-byte hash", genesisHex)
	}
	var mu sync.Mutex
	var told time.Time
	validator, err := storagevalidator.New(storagevalidator.Config{
		Genesis: storagevalidator.Hash(genesis),
		Account: registrar.Account(),
		Key:     registrar.SigningKey(),
		OnFull: func() {
			mu.Lock()
			defer mu.Unlock()
			if time.Since(told) >= time.Minute {
				told = time.Now()
				slog.Warn("networkvalidator: the storage listener is full and turns connections away; nodes it may have kept out are not scored")
			}
		},
	})
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, fmt.Errorf("listen on VALIDATOR_STORAGE_LISTEN: %w", err)
	}
	go func() {
		if err := validator.Serve(ctx, listener); err != nil {
			slog.Error("networkvalidator: the storage listener stopped", "error", err)
		}
	}()
	head, err := chain.FinalizedHead(ctx)
	if err != nil {
		return nil, err
	}
	if marker := storagechallenge.ChainMarker; marker != "" {
		_, found, err := chain.Storage(ctx, "0x"+hex.EncodeToString([]byte(marker)), head)
		if err != nil {
			return nil, fmt.Errorf("check that the chain has fast-challenges: %w", err)
		}
		if !found {
			return nil, errors.New("this validator is built with the fastchallenges tag, for a test chain whose runtime " +
				"has `fast-challenges`; this chain has not, so it does not start")
		}
	}
	recorded, _, err := chain.ServiceAddressAt(ctx, head, registrar.Account())
	if err != nil {
		return nil, err
	}
	if recorded != address {
		if err := registrar.SetServiceAddress(ctx, address); err != nil {
			return nil, fmt.Errorf("set_service_address: %w", err)
		}
		fmt.Printf("networkvalidator: recording %s as the address storage nodes dial\n", address)
	}
	fmt.Printf("networkvalidator: storage challenge on, listening on %s\n", listener.Addr())
	return networkvalidator.NewStorageChallenger(validator), nil
}
