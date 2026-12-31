package gateway

import (
	"sync"
	"testing"
	"time"

	"github.com/openinfra/network/internal/replicaroute"
)

// Forget writes the health table while routing and recording read and write it under the gateway's lock.
// Run with -race: a Forget that does not hold the lock races with a Record or a route read.
func TestForgetHoldsTheTableLockWhileRoutingReadsIt(t *testing.T) {
	g, err := New(Config{NoOwnAddresses: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: "127.0.0.1:1"}, AllowLoopbackEndpoints: true, Quorum: 1,
		AllowedObservers: []string{SelfObserver}, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			g.Forget(1)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			g.Record(replicaroute.Observation{Lease: 1, Observer: SelfObserver, Sequence: uint64(i + 1), Healthy: true,
				Deadline: time.Now().Add(time.Minute)})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			_ = g.LiveLeases()
		}
	}()
	wg.Wait()
}
