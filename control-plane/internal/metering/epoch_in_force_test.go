package metering

import (
	"context"
	"errors"
	"testing"
	"time"
)

type brokenEpochStore struct{ memoryEpochStore }

func (*brokenEpochStore) StoredEpoch(context.Context) (time.Time, bool, error) {
	return time.Time{}, false, errors.New("database is away")
}

// A replica that started before any date was accepted prices from the date
// another one stored; unread, the date is not taken for unset.
func TestEpochInForceComesFromTheStore(t *testing.T) {
	ctx := context.Background()
	store := &memoryEpochStore{}
	service := NewService(nil).WithEpochStore(store)

	if epoch, err := service.epochInForce(ctx); err != nil || epoch.Set {
		t.Fatalf("no date anywhere: epoch = %+v, err = %v", epoch, err)
	}
	start := time.Date(2999, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := store.StoreEpoch(ctx, start); err != nil {
		t.Fatal(err)
	}
	if epoch, err := service.epochInForce(ctx); err != nil || !epoch.Set || !epoch.Start.Equal(start) {
		t.Fatalf("stored date: epoch = %+v, err = %v", epoch, err)
	}
	if _, err := NewService(nil).WithEpochStore(&brokenEpochStore{}).epochInForce(ctx); err == nil {
		t.Fatal("an unread date was taken for unset")
	}
}
