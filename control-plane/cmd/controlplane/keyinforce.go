package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/keyinforce"
	"github.com/openinfra/network/internal/providerjoin"
)

// chainKeyReader adapts the bridge's finalized read of the keys in force to keyinforce.Reader.
type chainKeyReader struct{ chain *blockchainbridge.RPCClient }

func (r chainKeyReader) ReadKeysInForce(ctx context.Context, accounts [][32]byte) ([]keyinforce.Read, error) {
	reads, err := r.chain.FinalizedKeysInForce(ctx, accounts)
	if err != nil {
		return nil, err
	}
	out := make([]keyinforce.Read, 0, len(reads))
	for _, read := range reads {
		out = append(out, keyinforce.Read{Account: read.Account, Current: read.Current, Rotations: read.Rotations, Block: read.Block})
	}
	return out, nil
}

// envDurationOr reads a positive duration from the environment, or returns fallback when it is unset.
func envDurationOr(name string, fallback time.Duration) (time.Duration, error) {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration", name)
	}
	return d, nil
}

// startKeyInForceSync keeps the stored keys in force current from the chain (ADR-045 Amendment 9 §1). A provider
// whose last read is older than OPENINFRA_KEY_IN_FORCE_MAX_AGE is refused until the next read is stored.
func startKeyInForceSync(ctx context.Context, pool *pgxpool.Pool, chain *blockchainbridge.RPCClient, repository *providerjoin.PostgresRepository, service *providerjoin.Service) error {
	interval, err := envDurationOr("OPENINFRA_KEY_IN_FORCE_INTERVAL", 30*time.Second)
	if err != nil {
		return err
	}
	maxAge, err := envDurationOr("OPENINFRA_KEY_IN_FORCE_MAX_AGE", 5*time.Minute)
	if err != nil {
		return err
	}
	minRefresh, err := envDurationOr("OPENINFRA_KEY_IN_FORCE_MIN_REFRESH", 10*time.Second)
	if err != nil {
		return err
	}
	syncer := keyinforce.NewSyncer(keyinforce.New(pool), chainKeyReader{chain: chain}, slog.Default(), minRefresh)
	repository.SetKeyMaxAge(maxAge)
	service.SetKeyRefresher(syncer)
	go syncer.Run(ctx, interval)
	return nil
}
