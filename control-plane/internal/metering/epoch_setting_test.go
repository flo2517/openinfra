package metering

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type memoryEpochStore struct {
	start *time.Time
	// racer, when set, is stored by another replica just before StoreEpoch.
	racer *time.Time
}

func (s *memoryEpochStore) StoredEpoch(context.Context) (time.Time, bool, error) {
	if s.start == nil {
		return time.Time{}, false, nil
	}
	return *s.start, true, nil
}

func (s *memoryEpochStore) StoreEpoch(_ context.Context, start time.Time) (time.Time, error) {
	if s.racer != nil {
		s.start = s.racer
	}
	if s.start == nil {
		s.start = &start
	}
	return *s.start, nil
}

func TestResolveEpoch(t *testing.T) {
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	later := now.Add(time.Hour)
	const laterText = "2030-01-01T13:00:00Z"
	ctx := context.Background()

	t.Run("unset bills nothing and stores nothing", func(t *testing.T) {
		store := &memoryEpochStore{}
		epoch, err := ResolveEpoch(ctx, store, "", now)
		if err != nil || epoch.Set || store.start != nil {
			t.Fatalf("epoch %+v, stored %v, error %v", epoch, store.start, err)
		}
	})
	t.Run("a coming date is stored and accepted again after it has passed", func(t *testing.T) {
		store := &memoryEpochStore{}
		for _, at := range []time.Time{now, later.Add(24 * time.Hour)} {
			epoch, err := ResolveEpoch(ctx, store, laterText, at)
			if err != nil || !epoch.Set || !epoch.Start.Equal(later) || epoch.NetworkCharges {
				t.Fatalf("at %s: epoch %+v, error %v", at, epoch, err)
			}
		}
	})
	t.Run("the same instant in another zone is the same date", func(t *testing.T) {
		store := &memoryEpochStore{start: &later}
		if _, err := ResolveEpoch(ctx, store, "2030-01-01T14:00:00+01:00", now); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a past date is refused the first time", func(t *testing.T) {
		store := &memoryEpochStore{}
		_, err := ResolveEpoch(ctx, store, "2030-01-01T11:59:59Z", now)
		if !errors.Is(err, ErrEpochInPast) || store.start != nil {
			t.Fatalf("stored %v, error %v", store.start, err)
		}
	})
	for name, test := range map[string]struct {
		store      memoryEpochStore
		configured string
		want       string
	}{
		"a stored date cannot be changed": {memoryEpochStore{start: &later}, "2031-01-01T00:00:00Z", "cannot be changed"},
		"a stored date cannot be removed": {memoryEpochStore{start: &later}, "", "cannot be removed"},
		"the second of two replicas with another date is refused": {
			memoryEpochStore{racer: &later}, "2031-01-01T00:00:00Z", "cannot be changed"},
		"not a date":            {memoryEpochStore{}, "tomorrow", "RFC 3339"},
		"a fraction of seconds": {memoryEpochStore{}, "2030-01-01T13:00:00.5Z", "whole seconds"},
	} {
		t.Run(name, func(t *testing.T) {
			epoch, err := ResolveEpoch(ctx, &test.store, test.configured, now)
			if err == nil || !strings.Contains(err.Error(), test.want) || epoch.Set {
				t.Fatalf("epoch %+v, error %v, want %q", epoch, err, test.want)
			}
		})
	}
}
