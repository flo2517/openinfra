package tenantclient

import "testing"

// A queue must state at least two entries more than its producers, each of the largest size as stored. A smaller
// queue could fill, be acked and still have no segment that is freed.
func TestAQueueSmallerThanTheMinimumIsRefused(t *testing.T) {
	p := validPolicy(t)
	min := p.MinMaxBytes()
	p.MaxBytes = min - 1
	if err := p.Validate(); err == nil {
		t.Fatal("a queue below the minimum must be refused")
	}
	p.MaxBytes = min
	if err := p.Validate(); err != nil {
		t.Fatalf("a queue of exactly the minimum must be accepted: %v", err)
	}
}
