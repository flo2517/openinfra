package keyinforce

import (
	"errors"
	"testing"
	"time"
)

func TestCheckInForceRefusesPendingAndUnknownKeys(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	if err := CheckInForce(false, true, false, nil, 0, now); !errors.Is(err, ErrNotInForce) {
		t.Fatalf("pending: %v, want ErrNotInForce", err)
	}
	if err := CheckInForce(false, false, true, nil, 0, now); !errors.Is(err, ErrNotInForce) {
		t.Fatalf("unknown: %v, want ErrNotInForce", err)
	}
	if err := CheckInForce(false, false, false, nil, 0, now); err != nil {
		t.Fatalf("settled key with no age limit: %v", err)
	}
}

func TestCheckInForceRefusesARotatedKey(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	if err := CheckInForce(true, false, false, nil, 0, now); !errors.Is(err, ErrNotInForce) {
		t.Fatalf("rotated: %v, want ErrNotInForce", err)
	}
}

func TestCheckInForceRefusesOldAndUnreadKeysWhenAgeIsSet(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fresh := now.Add(-time.Minute)
	stale := now.Add(-time.Hour)
	if err := CheckInForce(false, false, false, &fresh, 5*time.Minute, now); err != nil {
		t.Fatalf("fresh read: %v", err)
	}
	if err := CheckInForce(false, false, false, &stale, 5*time.Minute, now); !errors.Is(err, ErrReadStale) {
		t.Fatalf("stale read: %v, want ErrReadStale", err)
	}
	if err := CheckInForce(false, false, false, nil, 5*time.Minute, now); !errors.Is(err, ErrReadStale) {
		t.Fatalf("never read: %v, want ErrReadStale", err)
	}
}
