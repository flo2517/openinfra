// Package faucet grants test tokens on the public testnet (issue #340).
//
// A grant is a transfer from the faucet's own funded account, made through a
// Funder. Each address has a daily quota, so one address cannot drain the
// reserve. Test tokens have no value and the chain may be reset, so the quota
// is a fairness control, not a security boundary.
//
// The faucet holds its quota in memory. A restart resets the counters, which
// is acceptable on a test network and is noted in the operator docs.
package faucet

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Funder makes the transfer. blockchainbridge.Registrar.FundAccount satisfies
// it, signed by the faucet's own account, never by sudo.
type Funder interface {
	FundAccount(ctx context.Context, dest [32]byte, amount uint64) error
}

// Config sets the grant size and the daily quota per address, in the chain's
// base unit.
type Config struct {
	PerRequest uint64
	DailyLimit uint64
	// GlobalDailyLimit caps the total granted across all addresses per UTC
	// day, so a script that creates many accounts cannot empty the reserve.
	GlobalDailyLimit uint64
}

// ErrQuotaExceeded means the address has used its daily quota.
var ErrQuotaExceeded = errors.New("faucet: daily quota for this address is used up")

// ErrGlobalQuotaExceeded means the faucet's total for the day is used up.
var ErrGlobalQuotaExceeded = errors.New("faucet: the daily total for the faucet is used up")

// ErrInvalidConfig means the configuration cannot grant anything sensible.
var ErrInvalidConfig = errors.New("faucet: invalid configuration")

// Faucet is safe for concurrent use. It holds a lock across the funding call,
// so grants run one at a time and cannot race on the faucet's account nonce.
type Faucet struct {
	funder Funder
	cfg    Config
	now    func() time.Time

	mu      sync.Mutex
	granted map[string]uint64 // key: UTC day + address hex
	// globalDay and globalUsed track the faucet-wide total for globalDay.
	globalDay  string
	globalUsed uint64
}

// New builds a faucet. A nil now uses the wall clock.
func New(funder Funder, cfg Config, now func() time.Time) (*Faucet, error) {
	if funder == nil {
		return nil, fmt.Errorf("%w: funder is required", ErrInvalidConfig)
	}
	if cfg.PerRequest == 0 {
		return nil, fmt.Errorf("%w: per-request amount must be positive", ErrInvalidConfig)
	}
	if cfg.DailyLimit < cfg.PerRequest {
		return nil, fmt.Errorf("%w: daily limit must cover one request", ErrInvalidConfig)
	}
	if cfg.GlobalDailyLimit < cfg.PerRequest {
		return nil, fmt.Errorf("%w: global daily limit must cover one request", ErrInvalidConfig)
	}
	if now == nil {
		now = time.Now
	}
	return &Faucet{funder: funder, cfg: cfg, now: now, granted: make(map[string]uint64)}, nil
}

// Grant funds dest by PerRequest if its daily quota allows, and returns the
// amount granted. The quota is charged before the transfer and refunded if the
// transfer fails, so a failed submission does not use up a day's quota.
func (f *Faucet) Grant(ctx context.Context, dest [32]byte) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	day := f.now().UTC().Format("2006-01-02")
	key := day + ":" + hex.EncodeToString(dest[:])
	f.pruneOtherDays(day)

	if f.globalDay != day {
		f.globalDay = day
		f.globalUsed = 0
	}
	used := f.granted[key]
	if used+f.cfg.PerRequest > f.cfg.DailyLimit {
		return 0, ErrQuotaExceeded
	}
	if f.globalUsed+f.cfg.PerRequest > f.cfg.GlobalDailyLimit {
		return 0, ErrGlobalQuotaExceeded
	}
	f.granted[key] = used + f.cfg.PerRequest
	f.globalUsed += f.cfg.PerRequest
	if err := f.funder.FundAccount(ctx, dest, f.cfg.PerRequest); err != nil {
		if used == 0 {
			delete(f.granted, key)
		} else {
			f.granted[key] = used
		}
		f.globalUsed -= f.cfg.PerRequest
		return 0, fmt.Errorf("faucet: transfer: %w", err)
	}
	return f.cfg.PerRequest, nil
}

// pruneOtherDays drops quota entries from earlier days so memory stays bounded
// by the number of addresses seen today. The caller holds f.mu.
func (f *Faucet) pruneOtherDays(day string) {
	for key := range f.granted {
		if !strings.HasPrefix(key, day+":") {
			delete(f.granted, key)
		}
	}
}

// ParseAddress accepts a 32-byte account as 64 hex digits, with an optional
// 0x prefix.
func ParseAddress(text string) ([32]byte, error) {
	var out [32]byte
	raw := strings.TrimPrefix(strings.TrimSpace(text), "0x")
	bytes, err := hex.DecodeString(raw)
	if err != nil {
		return out, fmt.Errorf("address is not hex: %w", err)
	}
	if len(bytes) != 32 {
		return out, fmt.Errorf("address must be 32 bytes, got %d", len(bytes))
	}
	copy(out[:], bytes)
	return out, nil
}
