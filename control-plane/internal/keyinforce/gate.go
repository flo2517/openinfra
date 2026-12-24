package keyinforce

import (
	"errors"
	"sync/atomic"
	"time"
)

// maxAgeNanos is the age after which a stored read of a key in force is refused, for every reader in the process.
// One value, so no reader can apply a different rule (RA45). Zero leaves the age unchecked.
var maxAgeNanos atomic.Int64

// SetMaxAge sets the process-wide maximum age of a stored read of a key in force. It is set once at startup.
func SetMaxAge(d time.Duration) { maxAgeNanos.Store(int64(d)) }

// MaxAge returns the process-wide maximum age.
func MaxAge() time.Duration { return time.Duration(maxAgeNanos.Load()) }

// ErrNotInForce refuses a provider whose key in force the Control Plane cannot vouch for: the provider has rotated
// (refused until the composite key path lands, ADR-045 Amendment 9 §1), a rotation waits for its composite key, or a
// rotation the chain shows could not be stored.
var ErrNotInForce = errors.New("the provider's key in force is not settled: its key was rotated, or its rotation is waiting for a composite key or for a chain read to be stored")

// ErrReadStale refuses a provider whose key in force was not read from the chain recently enough.
var ErrReadStale = errors.New("the provider's key in force was not read from the chain recently enough: the Control Plane refuses it until a newer read is stored")

// CheckInForce is the one gate every reader of a provider's key in force uses. A rotated, pending or unknown key is
// always refused. A read older than maxAge is refused when maxAge is positive; zero leaves the age unchecked.
func CheckInForce(rotated, pending, unknown bool, checkedAt *time.Time, maxAge time.Duration, now time.Time) error {
	if rotated || pending || unknown {
		return ErrNotInForce
	}
	if maxAge > 0 && (checkedAt == nil || now.Sub(*checkedAt) > maxAge) {
		return ErrReadStale
	}
	return nil
}
