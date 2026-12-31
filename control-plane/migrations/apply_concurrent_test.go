package migrations_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/migrations"
)

// Two replicas that start at the same time against a fresh schema must both
// come up: one applies the migrations, the other waits for it and finds them
// applied. Without a lock, the second replica runs the same DDL and fails.
func TestConcurrentApplyBothSucceed(t *testing.T) {
	ctx, pool := newScratchSchema(t)
	second, err := pgxpool.NewWithConfig(ctx, pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(second.Close)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, p := range []*pgxpool.Pool{pool, second} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = migrations.Apply(ctx, p)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("replica %d: Apply() while another replica migrates: %v", i, err)
		}
	}
}

// A pool of one connection migrates too: the lock and the migrations share that connection.
func TestApplyNeedsOneConnection(t *testing.T) {
	ctx, pool := newScratchSchema(t)
	config := pool.Config()
	config.MaxConns = 1
	single, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(single.Close)
	bounded, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := migrations.Apply(bounded, single); err != nil {
		t.Fatal(err)
	}
}
