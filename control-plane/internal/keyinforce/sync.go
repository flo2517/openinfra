package keyinforce

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"
)

// Read is one account's key in force at one finalized block, as the chain shows it.
type Read struct {
	Account   [32]byte
	Current   []byte
	Rotations uint64
	Block     uint64
}

// Reader reads the key in force of accounts at one finalized block. The command adapts the chain bridge to it.
type Reader interface {
	ReadKeysInForce(ctx context.Context, accounts [][32]byte) ([]Read, error)
}

// Syncer stores what the chain shows (ADR-045 Amendment 9 §1). The chain is the source: nothing here trusts a
// message from the Agent that it has rotated. A read that is behind the stored state is refused and the stored
// state stays. A newer rotation that cannot be stored marks its provider unknown, so the replaced key is refused
// too.
type Syncer struct {
	store      *Store
	reader     Reader
	logger     *slog.Logger
	minRefresh time.Duration
	now        func() time.Time

	// mu guards the refresh bookkeeping only: lastRefresh and inflight.
	mu sync.Mutex
	// storeMu serializes the storing of reads. It is never held by the bookkeeping, so a store cannot hold up a refresh's
	// check, and a refresh's bookkeeping cannot hold up a store.
	storeMu     sync.Mutex
	lastRefresh map[[32]byte]time.Time
	inflight    map[[32]byte]*refreshCall
	// slots limits how many chain reads for refreshes run at once.
	slots chan struct{}
}

// maxConcurrentRefresh is the number of refresh reads that may run at once across all accounts.
const maxConcurrentRefresh = 4

// refreshReadTimeout bounds one refresh read (a variable so a test can shorten it). The read is owned by the refresh, not by the caller that asked for it, so the
// caller's deadline or cancellation cannot fail the others waiting on the same account.
var refreshReadTimeout = 5 * time.Second

// refreshStoreTimeout bounds the storing of one refresh read, from the moment the store lock is held.
var refreshStoreTimeout = 5 * time.Second

// refreshCall is one refresh read that others may wait on.
type refreshCall struct {
	done chan struct{}
	err  error
}

// NewSyncer returns a Syncer. minRefresh limits how often one account is read again on a refresh request.
func NewSyncer(store *Store, reader Reader, logger *slog.Logger, minRefresh time.Duration) *Syncer {
	return &Syncer{
		store:       store,
		reader:      reader,
		logger:      logger,
		minRefresh:  minRefresh,
		now:         time.Now,
		lastRefresh: map[[32]byte]time.Time{},
		inflight:    map[[32]byte]*refreshCall{},
		slots:       make(chan struct{}, maxConcurrentRefresh),
	}
}

// SyncOnce reads every provider's key in force at one finalized block and stores each read.
func (y *Syncer) SyncOnce(ctx context.Context) error {
	accounts, err := y.store.Accounts(ctx)
	if err != nil {
		return err
	}
	reads, err := y.reader.ReadKeysInForce(ctx, accounts)
	if err != nil {
		return err
	}
	y.storeMu.Lock()
	defer y.storeMu.Unlock()
	for _, read := range reads {
		y.apply(ctx, read)
	}
	return nil
}

// Refresh reads one account again, at most once per minRefresh. It is the one extra read a signature by a key
// the Control Plane does not hold causes before it is refused. It reports whether a read was made.
//
// The chain read runs without the lock, so one slow read cannot hold up the others. A caller that arrives while
// a read for its account is in flight waits for that read, and gives up when its own context ends.
func (y *Syncer) Refresh(ctx context.Context, account [32]byte) (bool, error) {
	y.mu.Lock()
	if call, ok := y.inflight[account]; ok {
		y.mu.Unlock()
		select {
		case <-call.done:
			return false, call.err
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	now := y.now()
	if last, ok := y.lastRefresh[account]; ok && now.Sub(last) < y.minRefresh {
		y.mu.Unlock()
		return false, nil
	}
	y.lastRefresh[account] = now
	call := &refreshCall{done: make(chan struct{})}
	y.inflight[account] = call
	y.mu.Unlock()

	// The read runs on its own context. The caller waits only as long as its own context allows.
	go func() {
		readCtx, cancel := context.WithTimeout(context.Background(), refreshReadTimeout)
		defer cancel()
		call.err = y.readOne(readCtx, account)
		y.mu.Lock()
		delete(y.inflight, account)
		if errors.Is(call.err, errNoSlot) {
			// An account that got no slot keeps its turn: it may ask again at once.
			delete(y.lastRefresh, account)
		}
		y.mu.Unlock()
		close(call.done)
	}()

	select {
	case <-call.done:
		return true, call.err
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// errNoSlot reports that a refresh could not get one of the shared read slots before its time ran out.
var errNoSlot = errors.New("key in force: no refresh slot before the deadline")

// readOne makes one chain read for one account and stores it. The slot is waited for under the refresh's own limit (ctx).
// Once a slot is held, the read and the storing each get their own limit, from the moment they start, so a slot won late
// still leaves the read its full time. The store lock is held only for storing.
func (y *Syncer) readOne(ctx context.Context, account [32]byte) error {
	select {
	case y.slots <- struct{}{}:
	case <-ctx.Done():
		return errNoSlot
	}
	readCtx, cancelRead := context.WithTimeout(context.Background(), refreshReadTimeout)
	reads, err := y.reader.ReadKeysInForce(readCtx, [][32]byte{account})
	cancelRead()
	<-y.slots
	if err != nil {
		return err
	}
	y.storeMu.Lock()
	defer y.storeMu.Unlock()
	storeCtx, cancelStore := context.WithTimeout(context.Background(), refreshStoreTimeout)
	defer cancelStore()
	for _, read := range reads {
		y.apply(storeCtx, read)
	}
	return nil
}

// Run calls SyncOnce now and then every interval, until ctx ends. A failed read is logged and does not stop the loop:
// the stored read ages, and the readers refuse it once it is older than their limit.
func (y *Syncer) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := y.SyncOnce(ctx); err != nil && ctx.Err() == nil {
			y.logger.Error("key in force read failed; providers age until a read stores", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// errRotatedKeyMissing: a read shows a rotation and no key in force.
var errRotatedKeyMissing = errors.New("keyinforce: the read shows a rotation without its key")

// apply stores one read. The caller holds y.storeMu.
func (y *Syncer) apply(ctx context.Context, read Read) {
	stored, err := y.store.Current(ctx, read.Account)
	if err != nil {
		y.logger.Error("key in force: read the stored state", "error", err)
		return
	}
	key := Key{Account: read.Account, PresentKey: read.Account, Rotations: read.Rotations, Block: read.Block}
	if len(read.Current) == 32 {
		copy(key.PresentKey[:], read.Current)
	}
	// The chain writes a rotation's count and its key together. A count without
	// its key is a wrong read, and never puts the replaced key back in force.
	if read.Rotations > 0 && len(read.Current) != 32 {
		err = errRotatedKeyMissing
	} else {
		err = y.store.Apply(ctx, key)
	}
	switch {
	case err == nil:
		return
	case errors.Is(err, ErrSmallerCounter):
		y.logger.Warn("key in force: a read with a smaller rotation counter is refused; the stored state stays", "rotations", read.Rotations, "stored", stored.Rotations)
		return
	case errors.Is(err, ErrOlderBlock) && read.Rotations == stored.Rotations:
		y.logger.Warn("key in force: a read behind the stored block is refused; the stored state stays", "block", read.Block, "stored", stored.Block)
		return
	}
	// A rotation the chain shows that cannot be stored. The provider is refused, including under its
	// replaced key, until a read is stored. The operator is told here and in the refusals.
	if markErr := y.store.MarkUnknown(ctx, read.Account, read.Rotations, read.Block); markErr != nil {
		y.logger.Error("key in force: mark unknown failed", "error", markErr)
	}
	y.logger.Error("key in force: the chain shows a key the Control Plane cannot store; the provider is refused until it can", "error", err, "rotations", read.Rotations)
}
