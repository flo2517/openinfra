// Package faucet grants test tokens on the public testnet (issue #340).
//
// A grant is a transfer from the faucet's own funded account, made through a
// Funder. Each address has a daily quota, so one address cannot drain the
// reserve. Test tokens have no value and the chain may be reset, so the quota
// is a fairness control, not a security boundary.
//
// A grant is reported only after the transfer is confirmed. When the outcome
// cannot be established, the quota stays charged.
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

	"github.com/openinfra/network/internal/blockchainbridge"
)

// Funder makes the transfer. blockchainbridge.Registrar.TransferConfirmed
// satisfies it, signed by the faucet's own account, never by sudo. It returns
// nil only for a confirmed transfer, and an error wrapping
// blockchainbridge.ErrTransferNotSent only when the transfer certainly did not
// happen.
type Funder interface {
	TransferConfirmed(ctx context.Context, dest [32]byte, amount uint64) error
}

// Default time limits. Their sum stays under the server's write timeout, so a
// caller that was made to wait still receives the answer.
const (
	defaultTransferTimeout = 40 * time.Second
	defaultQueueTimeout    = 15 * time.Second
)

// Config sets the grant size and the daily quota per address, in the chain's
// base unit.
type Config struct {
	PerRequest uint64
	DailyLimit uint64
	// GlobalDailyLimit caps the total granted across all addresses per UTC
	// day, so a script that creates many accounts cannot empty the reserve.
	GlobalDailyLimit uint64
	// TransferTimeout bounds one transfer, submission and confirmation
	// together. QueueTimeout bounds the wait for an earlier transfer to end.
	// Zero selects the default.
	TransferTimeout time.Duration
	QueueTimeout    time.Duration
}

// ErrQuotaExceeded means the address has used its daily quota.
var ErrQuotaExceeded = errors.New("faucet: daily quota for this address is used up")

// ErrGlobalQuotaExceeded means the faucet's total for the day is used up.
var ErrGlobalQuotaExceeded = errors.New("faucet: the daily total for the faucet is used up")

// ErrBusy means an earlier transfer did not end in time. Nothing was charged.
var ErrBusy = errors.New("faucet: busy, try again shortly")

// ErrUnconfirmed means the transfer may or may not happen. The quota stays
// charged.
var ErrUnconfirmed = errors.New("faucet: the transfer could not be confirmed")

// ErrInvalidConfig means the configuration cannot grant anything sensible.
var ErrInvalidConfig = errors.New("faucet: invalid configuration")

// Faucet is safe for concurrent use. Transfers run one at a time, so they
// cannot race on the faucet's account nonce.
type Faucet struct {
	funder Funder
	cfg    Config
	now    func() time.Time

	// slot holds one value while a transfer is running. Only its holder
	// charges or refunds.
	slot chan struct{}

	mu      sync.Mutex        // guards the counters below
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
	if cfg.TransferTimeout < 0 || cfg.QueueTimeout < 0 {
		return nil, fmt.Errorf("%w: time limits must not be negative", ErrInvalidConfig)
	}
	if cfg.TransferTimeout == 0 {
		cfg.TransferTimeout = defaultTransferTimeout
	}
	if cfg.QueueTimeout == 0 {
		cfg.QueueTimeout = defaultQueueTimeout
	}
	if now == nil {
		now = time.Now
	}
	return &Faucet{funder: funder, cfg: cfg, now: now, slot: make(chan struct{}, 1), granted: make(map[string]uint64)}, nil
}

// Grant funds dest by PerRequest if its daily quota allows, and returns the
// amount granted once the transfer is confirmed.
//
// ctx bounds the wait for an earlier transfer. Once this transfer starts, it
// no longer follows ctx: a caller that leaves does not interrupt it. The quota
// is charged before the transfer and refunded only if the transfer certainly
// did not happen.
func (f *Faucet) Grant(ctx context.Context, dest [32]byte) (uint64, error) {
	address := hex.EncodeToString(dest[:])
	// Refuse early, so a caller over its quota does not wait for a transfer.
	if err := f.checkQuota(address); err != nil {
		return 0, err
	}

	queue := time.NewTimer(f.cfg.QueueTimeout)
	defer queue.Stop()
	select {
	case f.slot <- struct{}{}:
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-queue.C:
		return 0, ErrBusy
	}
	defer func() { <-f.slot }()
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	day, err := f.charge(address)
	if err != nil {
		return 0, err
	}
	transferCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), f.cfg.TransferTimeout)
	defer cancel()
	if err := f.funder.TransferConfirmed(transferCtx, dest, f.cfg.PerRequest); err != nil {
		if errors.Is(err, blockchainbridge.ErrTransferNotSent) {
			f.refund(day, address)
			return 0, fmt.Errorf("faucet: transfer: %w", err)
		}
		return 0, fmt.Errorf("%w: %w", ErrUnconfirmed, err)
	}
	return f.cfg.PerRequest, nil
}

func (f *Faucet) checkQuota(address string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.quotaError(f.today(), address)
}

// charge books one grant and returns the day it was booked on.
func (f *Faucet) charge(address string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	day := f.today()
	if err := f.quotaError(day, address); err != nil {
		return "", err
	}
	f.granted[day+":"+address] += f.cfg.PerRequest
	f.globalUsed += f.cfg.PerRequest
	return day, nil
}

// refund returns one grant booked on day.
func (f *Faucet) refund(day, address string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.globalDay != day {
		return // the counters of that day are already gone
	}
	key := day + ":" + address
	f.granted[key] -= f.cfg.PerRequest
	if f.granted[key] == 0 {
		delete(f.granted, key)
	}
	f.globalUsed -= f.cfg.PerRequest
}

// today returns the current UTC day. The caller holds f.mu.
func (f *Faucet) today() string {
	return f.now().UTC().Format("2006-01-02")
}

// quotaError reports whether one more grant to address fits on day. It drops
// nothing that day still needs. The caller holds f.mu.
func (f *Faucet) quotaError(day, address string) error {
	if f.globalDay != day {
		f.pruneOtherDays(day)
		f.globalDay = day
		f.globalUsed = 0
	}
	if f.granted[day+":"+address]+f.cfg.PerRequest > f.cfg.DailyLimit {
		return ErrQuotaExceeded
	}
	if f.globalUsed+f.cfg.PerRequest > f.cfg.GlobalDailyLimit {
		return ErrGlobalQuotaExceeded
	}
	return nil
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
