package blockchainbridge

import (
	"context"
	"errors"
	"sync"
)

// ErrRegistrarBusy reports that too many submissions already wait for the
// provider account. The caller should retry later; nothing was sent.
var ErrRegistrarBusy = errors.New("the provider account already has submissions waiting; retry later")

// maxRegistrarWaiters bounds how many callers may wait for the account at
// once (NL4). A caller beyond the bound is refused at once, not queued.
const maxRegistrarWaiters = 16

// fairLock is a FIFO lock for the registrar's account. Waiters get the lock in
// arrival order: a release hands it to the first waiter, so a stream of new
// callers cannot overtake one that has waited. A waiter whose context ends
// leaves the queue without taking the lock. The zero value is unlocked.
type fairLock struct {
	mu      sync.Mutex
	held    bool
	waiters []chan struct{}
}

// acquire takes the lock, waiting in line. It returns ctx.Err() when the
// context ends first, and ErrRegistrarBusy when the line is full.
func (l *fairLock) acquire(ctx context.Context) error {
	l.mu.Lock()
	if !l.held {
		l.held = true
		l.mu.Unlock()
		return nil
	}
	if len(l.waiters) >= maxRegistrarWaiters {
		l.mu.Unlock()
		return ErrRegistrarBusy
	}
	ch := make(chan struct{})
	l.waiters = append(l.waiters, ch)
	l.mu.Unlock()

	select {
	case <-ch:
		return nil
	case <-ctx.Done():
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	select {
	case <-ch:
		// The lock was handed to us as the context ended: pass it on.
		l.handOffLocked()
	default:
		for i, w := range l.waiters {
			if w == ch {
				l.waiters = append(l.waiters[:i], l.waiters[i+1:]...)
				break
			}
		}
	}
	return ctx.Err()
}

// acquireBlocking takes the lock with no deadline and no queue bound. It is
// for the few callers that have no context and run at start-up.
func (l *fairLock) acquireBlocking() {
	l.mu.Lock()
	if !l.held {
		l.held = true
		l.mu.Unlock()
		return
	}
	ch := make(chan struct{})
	l.waiters = append(l.waiters, ch)
	l.mu.Unlock()
	<-ch
}

// Unlock releases the lock and hands it to the first waiter, if any.
func (l *fairLock) Unlock() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.handOffLocked()
}

// handOffLocked gives the lock to the first waiter, or frees it when none
// waits. The caller holds l.mu.
func (l *fairLock) handOffLocked() {
	if len(l.waiters) == 0 {
		l.held = false
		return
	}
	ch := l.waiters[0]
	l.waiters = l.waiters[1:]
	close(ch)
}
