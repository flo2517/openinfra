package gateway

import (
	"errors"
	"sync"
)

// ReadShare is the chain-read limit shared by every customer's intake: one total, and one share
// for each customer. A read past a customer's share, or past the total, is refused as a retryable
// decision, so one customer's declarations cannot use up the reads of the others.
type ReadShare struct {
	mu       sync.Mutex
	total    int
	maxTotal int
	maxEach  int
	each     map[[32]byte]int
}

// ErrReadShareFull is returned when a read is refused for the customer's share or the total.
var ErrReadShareFull = errors.New("the chain reads of this customer, or of the gateway, are in use")

// NewReadShare returns a limit of maxTotal reads at once, and maxEach for each customer.
func NewReadShare(maxTotal, maxEach int) (*ReadShare, error) {
	if maxTotal <= 0 || maxEach <= 0 || maxEach > maxTotal {
		return nil, errors.New("a read share needs a total and a share for each customer, the share not above the total")
	}
	return &ReadShare{maxTotal: maxTotal, maxEach: maxEach, each: map[[32]byte]int{}}, nil
}

// take reserves one read for the customer, and returns the release that gives it back.
func (s *ReadShare) take(consumer [32]byte) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.total >= s.maxTotal || s.each[consumer] >= s.maxEach {
		return nil, ErrReadShareFull
	}
	s.total++
	s.each[consumer]++
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.total--
			if s.each[consumer]--; s.each[consumer] == 0 {
				delete(s.each, consumer)
			}
		})
	}, nil
}
