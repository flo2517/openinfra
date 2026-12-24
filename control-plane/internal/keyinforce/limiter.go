package keyinforce

import (
	"context"
	"time"
)

// Limiter bounds the chain reads that run at once, and gives each read its own deadline from the moment it holds a
// slot (ADR-045 Amendment 9; RA46, RA53, RA62). A caller that leaves does not stop the read, which ends on its own
// deadline, so a caller's deadline can never cut a read that another caller waits for.
type Limiter struct {
	slots   chan struct{}
	timeout time.Duration
}

// NewLimiter allows n reads at once, each with timeout after it gets its slot.
func NewLimiter(n int, timeout time.Duration) *Limiter {
	return &Limiter{slots: make(chan struct{}, n), timeout: timeout}
}

// Run waits for a slot, then runs read with a context of its own. It returns read's error, or the caller's context
// error if the caller leaves first.
func (l *Limiter) Run(ctx context.Context, read func(context.Context) error) error {
	select {
	case l.slots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	done := make(chan error, 1)
	go func() {
		defer func() { <-l.slots }()
		readCtx, cancel := context.WithTimeout(context.Background(), l.timeout)
		defer cancel()
		done <- read(readCtx)
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
