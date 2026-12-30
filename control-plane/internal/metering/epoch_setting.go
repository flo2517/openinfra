package metering

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// EpochSetting is the Control Plane's environment setting of the metering
// epoch, an RFC 3339 date in whole seconds. Empty, the default, bills nothing.
const EpochSetting = "OPENINFRA_METERING_EPOCH"

// EpochStore keeps the one metering epoch ever accepted.
type EpochStore interface {
	// StoredEpoch returns the accepted epoch, and false when there is none.
	StoredEpoch(ctx context.Context) (time.Time, bool, error)
	// StoreEpoch stores start unless an epoch is stored already, and returns
	// the stored one.
	StoreEpoch(ctx context.Context, start time.Time) (time.Time, error)
}

// ResolveEpoch settles the metering epoch at start, from the configured value
// and the stored one (ADR-078 Amendment 1). A date is accepted once, while it
// is not in the past, and is then final: the same value is needed at every
// later start, and every replica has to give it.
func ResolveEpoch(ctx context.Context, store EpochStore, configured string, now time.Time) (Epoch, error) {
	stored, found, err := store.StoredEpoch(ctx)
	if err != nil {
		return Epoch{}, fmt.Errorf("read the metering epoch: %w", err)
	}
	if configured == "" {
		if found {
			return Epoch{}, fmt.Errorf("metering: the epoch %s is already accepted and cannot be removed: set %s to that date",
				formatEpoch(stored), EpochSetting)
		}
		return Epoch{}, nil
	}
	start, err := time.Parse(time.RFC3339, configured)
	if err != nil || start.Nanosecond() != 0 {
		return Epoch{}, fmt.Errorf("metering: %s must be an RFC 3339 date in whole seconds, such as 2030-01-01T00:00:00Z, not %q",
			EpochSetting, configured)
	}
	if !found {
		if _, err := NewEpoch(start, now); err != nil {
			return Epoch{}, fmt.Errorf("%w: %s=%s", err, EpochSetting, configured)
		}
		// Another replica may have stored its own first.
		if stored, err = store.StoreEpoch(ctx, start); err != nil {
			return Epoch{}, fmt.Errorf("store the metering epoch: %w", err)
		}
	}
	if !stored.Equal(start) {
		return Epoch{}, fmt.Errorf("metering: the epoch %s is already accepted and cannot be changed: %s gives %s",
			formatEpoch(stored), EpochSetting, formatEpoch(start))
	}
	return Epoch{Set: true, Start: stored}, nil
}

func formatEpoch(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// StoredEpoch implements EpochStore on migration 000047's table.
func (r *PostgresRepository) StoredEpoch(ctx context.Context) (time.Time, bool, error) {
	var start time.Time
	err := r.pool.QueryRow(ctx, `SELECT starts_at FROM metering_epoch`).Scan(&start)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return start, true, nil
}

// StoreEpoch implements EpochStore. The table holds one row, so of two
// replicas storing at once, one wins and both read its date.
func (r *PostgresRepository) StoreEpoch(ctx context.Context, start time.Time) (time.Time, error) {
	if _, err := r.pool.Exec(ctx, `INSERT INTO metering_epoch (starts_at) VALUES ($1) ON CONFLICT DO NOTHING`, start); err != nil {
		return time.Time{}, err
	}
	stored, found, err := r.StoredEpoch(ctx)
	if err == nil && !found {
		err = errors.New("the stored epoch is gone")
	}
	return stored, err
}
