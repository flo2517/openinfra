package tenantclient

import "testing"

// A queue must state at least three of the largest entries. A smaller queue could fill, be acked and still never
// free a whole segment.
func TestAQueueSmallerThanThreeLargestEntriesIsRefused(t *testing.T) {
	p := validPolicy(t)
	p.MaxBytes = QueueMinMaxBytes - 1
	if err := p.Validate(); err == nil {
		t.Fatal("a queue below three largest entries must be refused")
	}
	p.MaxBytes = QueueMinMaxBytes
	if err := p.Validate(); err != nil {
		t.Fatalf("a queue of exactly the minimum must be accepted: %v", err)
	}
}
