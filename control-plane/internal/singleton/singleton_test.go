package singleton_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/openinfra/network/internal/singleton"
	"github.com/openinfra/network/internal/testsupport"
)

const (
	testRetry = 50 * time.Millisecond
	testPing  = 50 * time.Millisecond
)

func TestKeyIsStableAndDistinctPerLoop(t *testing.T) {
	loops := []string{"providerjoin.reconciler", "resourcemarket.reconciler", "pki.reconciler"}
	seen := map[int64]string{}
	for _, name := range loops {
		key := singleton.Key(name)
		if key != singleton.Key(name) {
			t.Fatalf("key for %q is not stable", name)
		}
		if other, dup := seen[key]; dup {
			t.Fatalf("loops %q and %q share lock key %d", name, other, key)
		}
		seen[key] = name
	}
}

func TestNewGateRejectsNilConfig(t *testing.T) {
	if _, err := singleton.NewGate(nil, singleton.Config{}); err == nil {
		t.Fatal("expected an error for a nil connection config")
	}
}

func newGate(t *testing.T) *singleton.Gate {
	t.Helper()
	connConfig, err := pgx.ParseConfig(testsupport.RequireDatabaseURL(t))
	if err != nil {
		t.Fatalf("parse database url: %v", err)
	}
	gate, err := singleton.NewGate(connConfig, singleton.Config{RetryInterval: testRetry, PingInterval: testPing})
	if err != nil {
		t.Fatalf("new gate: %v", err)
	}
	return gate
}

// runner records how many gates run a loop at the same moment.
type runner struct {
	running atomic.Int32
	maxSeen atomic.Int32
	started atomic.Int32
}

func (r *runner) loop(ctx context.Context) {
	r.started.Add(1)
	now := r.running.Add(1)
	for {
		seen := r.maxSeen.Load()
		if now <= seen || r.maxSeen.CompareAndSwap(seen, now) {
			break
		}
	}
	<-ctx.Done()
	r.running.Add(-1)
}

func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestOnlyOneGateRunsTheLoop(t *testing.T) {
	name := "test.exclusion." + t.Name()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	shared := &runner{}
	done := make(chan struct{}, 3)
	for i := 0; i < 3; i++ {
		gate := newGate(t)
		go func() {
			gate.Run(ctx, name, shared.loop)
			done <- struct{}{}
		}()
	}

	eventually(t, "one gate to start the loop", func() bool { return shared.running.Load() == 1 })
	// Give the other two gates many retry intervals to wrongly start it too.
	time.Sleep(20 * testRetry)
	if got := shared.maxSeen.Load(); got != 1 {
		t.Fatalf("loop ran on %d gates at once, want exactly 1", got)
	}
	if got := shared.started.Load(); got != 1 {
		t.Fatalf("loop started %d times with a healthy holder, want 1", got)
	}

	cancel()
	for i := 0; i < 3; i++ {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("a gate did not return after its context was cancelled")
		}
	}
	if shared.running.Load() != 0 {
		t.Fatal("loop still running after every gate returned")
	}
}

func TestDistinctNamesDoNotExcludeEachOther(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	a, b := &runner{}, &runner{}
	go newGate(t).Run(ctx, "test.distinct.a."+t.Name(), a.loop)
	go newGate(t).Run(ctx, "test.distinct.b."+t.Name(), b.loop)
	eventually(t, "both distinct loops to run", func() bool { return a.running.Load() == 1 && b.running.Load() == 1 })
}

func TestFailoverWhenTheHolderStops(t *testing.T) {
	name := "test.failover." + t.Name()
	parent, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()

	first, second := &runner{}, &runner{}
	firstCtx, cancelFirst := context.WithCancel(parent)
	firstDone := make(chan struct{})
	go func() {
		newGate(t).Run(firstCtx, name, first.loop)
		close(firstDone)
	}()
	eventually(t, "the first gate to hold the lock", func() bool { return first.running.Load() == 1 })

	go newGate(t).Run(parent, name, second.loop)
	time.Sleep(10 * testRetry)
	if second.started.Load() != 0 {
		t.Fatal("the second gate started the loop while the first held the lock")
	}

	// The holder goes away; PostgreSQL releases the lock with its session.
	cancelFirst()
	<-firstDone
	eventually(t, "the second gate to take over", func() bool { return second.running.Load() == 1 })
	if first.running.Load() != 0 {
		t.Fatal("the first loop is still running after its gate returned")
	}
}

func TestLoopIsCancelledWhenTheLockConnectionIsLost(t *testing.T) {
	databaseURL := testsupport.RequireDatabaseURL(t)
	name := "test.lostconn." + t.Name()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	holder := &runner{}
	go newGate(t).Run(ctx, name, holder.loop)
	eventually(t, "the gate to hold the lock", func() bool { return holder.running.Load() == 1 })

	// Terminate the backend that holds the advisory lock, from outside.
	admin, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatalf("connect admin: %v", err)
	}
	defer func() { _ = admin.Close(context.Background()) }()
	key := singleton.Key(name)
	var terminated int
	if err := admin.QueryRow(ctx, `
		SELECT count(pg_terminate_backend(pid)) FROM pg_locks
		WHERE locktype = 'advisory' AND granted
		  AND ((classid::bigint << 32) | objid::bigint) = $1`, key).Scan(&terminated); err != nil {
		t.Fatalf("terminate lock holder: %v", err)
	}
	if terminated != 1 {
		t.Fatalf("terminated %d backends holding the lock, want 1", terminated)
	}

	// The gate notices on its next ping, cancels the loop, and (being alone)
	// reacquires the lock and starts it again.
	eventually(t, "the loop to be restarted after the connection loss", func() bool { return holder.started.Load() >= 2 })
	if holder.maxSeen.Load() != 1 {
		t.Fatalf("loop overlapped with itself across the reconnect (%d at once)", holder.maxSeen.Load())
	}
}
