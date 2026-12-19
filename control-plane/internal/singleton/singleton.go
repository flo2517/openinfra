// Package singleton runs a background loop on at most one Control Plane
// replica at a time, using a PostgreSQL session-level advisory lock
// (ADR-064 §2).
//
// Request paths in the Control Plane are already safe with several replicas:
// workloads and escrow rows are claimed with FOR UPDATE SKIP LOCKED and
// every write is fenced on the version the worker observed. The loops
// started from cmd/controlplane/main.go (the provider-join, resource-market
// and PKI reconcilers) are not claim-based. Two replicas running the first
// two would both sign from the shared bridge account and collide on its
// nonce, so they go through a Gate.
//
// What the Gate is and is not:
//
//   - It is an efficiency and nonce-hygiene measure. Holding the lock grants
//     no authority, and a loop must stay idempotent on its own keys: an
//     iteration already in flight when leadership is lost can still reach the
//     chain once.
//   - Failover is PostgreSQL's. The lock lives on one dedicated connection
//     outside the pool; if the holder's process or connection dies, the
//     server releases the lock and another replica takes it on its next try.
//   - The holder pings its connection on every PingInterval and cancels the
//     loop's context as soon as a ping fails, so a partitioned holder stops
//     instead of running beside its successor.
//
// The lock needs a real session, so it does not work through a pooler in
// transaction mode (PgBouncer). The Control Plane connects to PostgreSQL
// directly.
package singleton

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// Default timings (ADR-064 §2: retry 5 seconds with jitter).
const (
	DefaultRetryInterval = 5 * time.Second
	DefaultPingInterval  = 2 * time.Second
	// pingTimeout bounds one liveness check so a black-holed connection is
	// noticed within about PingInterval + pingTimeout.
	pingTimeout = 2 * time.Second
	// connectTimeout bounds one attempt to open the dedicated connection.
	connectTimeout = 5 * time.Second
	// lockKeyNamespace keeps these keys apart from other advisory locks the
	// Control Plane takes (wallet login, Neutron ports), which key on data.
	lockKeyNamespace = "openinfra.singleton."
)

// Config tunes a Gate. Zero values select the defaults above.
type Config struct {
	RetryInterval time.Duration
	PingInterval  time.Duration
}

// Gate acquires named advisory locks on dedicated connections.
type Gate struct {
	connConfig *pgx.ConnConfig
	cfg        Config
}

// NewGate returns a Gate that opens its dedicated connections from
// connConfig. The config is copied.
func NewGate(connConfig *pgx.ConnConfig, cfg Config) (*Gate, error) {
	if connConfig == nil {
		return nil, errors.New("singleton: connection config is required")
	}
	if cfg.RetryInterval <= 0 {
		cfg.RetryInterval = DefaultRetryInterval
	}
	if cfg.PingInterval <= 0 {
		cfg.PingInterval = DefaultPingInterval
	}
	return &Gate{connConfig: connConfig.Copy(), cfg: cfg}, nil
}

// Key returns the 64-bit advisory-lock key for a loop name. It is derived by
// hashing a fixed namespace and the name, never from user input, so it is
// stable across processes and releases.
func Key(name string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(lockKeyNamespace + name))
	return int64(h.Sum64()) //nolint:gosec // advisory lock key, not a security boundary
}

// Run keeps trying to become the holder of name's lock, runs loop while it
// holds it, and returns only when ctx is cancelled.
//
// loop receives a context that is cancelled when ctx is cancelled or when
// the Gate loses its lock connection. loop must return promptly once its
// context is cancelled. If loop returns while the lock is still held, the
// lock is released and the Gate goes back to competing for it after the
// retry interval.
func (g *Gate) Run(ctx context.Context, name string, loop func(ctx context.Context)) {
	key := Key(name)
	for {
		if ctx.Err() != nil {
			return
		}
		held, err := g.tryHold(ctx, name, key, loop)
		switch {
		case err != nil && ctx.Err() == nil:
			slog.Warn("singleton: could not hold lock", "loop", name, "error", err)
		case held:
			slog.Info("singleton: released lock", "loop", name)
		}
		if !sleep(ctx, jitter(g.cfg.RetryInterval)) {
			return
		}
	}
}

// tryHold makes one attempt. It reports whether the lock was acquired.
func (g *Gate) tryHold(ctx context.Context, name string, key int64, loop func(ctx context.Context)) (bool, error) {
	connectCtx, cancelConnect := context.WithTimeout(ctx, connectTimeout)
	conn, err := pgx.ConnectConfig(connectCtx, g.connConfig)
	cancelConnect()
	if err != nil {
		return false, fmt.Errorf("connect: %w", err)
	}
	defer func() {
		// Closing the session is what releases the advisory lock.
		closeCtx, cancel := context.WithTimeout(context.Background(), pingTimeout)
		defer cancel()
		_ = conn.Close(closeCtx)
	}()

	var acquired bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&acquired); err != nil {
		return false, fmt.Errorf("pg_try_advisory_lock: %w", err)
	}
	if !acquired {
		return false, nil
	}
	slog.Info("singleton: acquired lock, running loop", "loop", name)

	loopCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	loopDone := make(chan struct{})
	go func() {
		defer wg.Done()
		defer close(loopDone)
		loop(loopCtx)
	}()
	defer func() {
		cancel()
		wg.Wait()
	}()

	ticker := time.NewTicker(g.cfg.PingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return true, nil
		case <-loopDone:
			return true, nil
		case <-ticker.C:
			pingCtx, cancelPing := context.WithTimeout(ctx, pingTimeout)
			_, pingErr := conn.Exec(pingCtx, `SELECT 1`)
			cancelPing()
			if pingErr != nil {
				if ctx.Err() != nil {
					return true, nil
				}
				slog.Warn("singleton: lost the lock connection, stopping loop", "loop", name, "error", pingErr)
				return true, fmt.Errorf("ping: %w", pingErr)
			}
		}
	}
}

// jitter returns d scaled by a random factor in [0.5, 1.5).
func jitter(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (0.5 + rand.Float64())) //nolint:gosec // retry spreading, not a security boundary
}

// sleep waits for d or for ctx, and reports whether the full wait elapsed.
func sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
