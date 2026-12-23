package gateway

import (
	"context"
	"errors"
	"sync"
)

// ErrHeadBelowHighest is returned when a head reader answers with a block below one
// already used. The head is refused, so nothing decides at an older block (GC12).
var ErrHeadBelowHighest = errors.New("the finalized head is below one already used")

// SharedHead is the one finalized head source for the intake and the route builder (GC10,
// GC12). It never goes back: a head below the highest one used is refused.
type SharedHead struct {
	read    HeadReader
	mu      sync.Mutex
	highest uint64
}

// NewSharedHead wraps a head reader.
func NewSharedHead(read HeadReader) (*SharedHead, error) {
	if read == nil {
		return nil, errors.New("shared head needs a head reader")
	}
	return &SharedHead{read: read}, nil
}

// Read implements HeadReader. A refused head is an error, and the caller keeps its last
// proven state (routes keep their ttl; the intake answers 503).
func (h *SharedHead) Read(ctx context.Context) (string, uint64, error) {
	hash, number, err := h.read(ctx)
	if err != nil {
		return "", 0, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if number < h.highest {
		return "", 0, ErrHeadBelowHighest
	}
	h.highest = number
	return hash, number, nil
}

// Pin reads the head and returns ctx carrying its hash, for the reads of one decision.
func (h *SharedHead) Pin(ctx context.Context) (context.Context, error) {
	hash, _, err := h.Read(ctx)
	if err != nil {
		return ctx, err
	}
	return WithFinalizedHead(ctx, hash), nil
}
