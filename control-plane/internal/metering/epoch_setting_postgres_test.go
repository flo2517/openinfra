package metering

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPostgresKeepsOneEpochForReplicasStartingTogether(t *testing.T) {
	ctx, pool := newMeteringTestPool(t)
	repository := NewPostgresRepository(pool)
	now := time.Now()
	first := now.Add(time.Hour).UTC().Truncate(time.Second)

	const replicas = 8
	var wg sync.WaitGroup
	epochs := make([]Epoch, replicas)
	errs := make([]error, replicas)
	for i := range replicas {
		wg.Add(1)
		go func() {
			defer wg.Done()
			epochs[i], errs[i] = ResolveEpoch(ctx, repository, first.Add(time.Duration(i)*time.Second).Format(time.RFC3339), now)
		}()
	}
	wg.Wait()

	stored, found, err := repository.StoredEpoch(ctx)
	if err != nil || !found {
		t.Fatalf("stored %v, found %v, error %v", stored, found, err)
	}
	accepted := 0
	for i := range replicas {
		switch {
		case errs[i] == nil && epochs[i].Start.Equal(stored):
			accepted++
		case errs[i] == nil || !strings.Contains(errs[i].Error(), "cannot be changed"):
			t.Fatalf("replica %d: epoch %+v, error %v, stored %s", i, epochs[i], errs[i], stored)
		}
	}
	if accepted != 1 {
		t.Fatalf("%d replicas accepted their date, want 1", accepted)
	}
	// A later start, once the date has passed, still accepts it.
	again, err := ResolveEpoch(ctx, repository, stored.UTC().Format(time.RFC3339), stored.Add(48*time.Hour))
	if err != nil || !again.Start.Equal(stored) {
		t.Fatalf("epoch %+v, error %v", again, err)
	}
}
