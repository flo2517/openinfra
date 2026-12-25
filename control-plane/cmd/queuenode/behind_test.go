package main

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queuenode"
	"github.com/openinfra/network/internal/queuereplica"
)

// QG137: 0 turns the behind check off, as 0 does for the sweep; a negative period is refused, not a panic.
func TestBehindEnabledRefusesANegativePeriod(t *testing.T) {
	if on, err := behindEnabled(time.Minute); !on || err != nil {
		t.Fatalf("a minute: on=%v err=%v", on, err)
	}
	if on, err := behindEnabled(0); on || err != nil {
		t.Fatalf("zero: on=%v err=%v, want off without an error", on, err)
	}
	if _, err := behindEnabled(-time.Second); err == nil {
		t.Fatal("a negative period was accepted")
	}
}

// QG136: the behind check and the repair loop dial peers at the same time. The client map is safe for it:
// run under -race, this fails without the lock.
func TestWiringClientIsSafeForConcurrentDials(t *testing.T) {
	signer, err := queuereplica.InitNodeKey(filepath.Join(t.TempDir(), "replica.ed25519"))
	if err != nil {
		t.Fatal(err)
	}
	w := &repairWiring{signer: signer, clients: map[[32]byte]*queuenode.GRPCPeer{}}
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var p [32]byte
			p[0] = byte(i % 4)
			if _, err := w.client(p, "127.0.0.1:1"); err != nil {
				errs <- fmt.Errorf("dial %d: %w", i, err)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if len(w.clients) != 4 {
		t.Fatalf("%d clients, want 4 (one per provider)", len(w.clients))
	}
}
