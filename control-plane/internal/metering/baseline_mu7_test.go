package metering

import (
	"context"
	"testing"
	"time"
)

// MU7: the next statement's baseline is the time the Control Plane accepted the
// previous one. A period end the provider signed in advance, even one inside
// the clock tolerance, never sets a baseline.
func TestBaselineIsTheAcceptanceTimeNotTheProviderPeriodEnd(t *testing.T) {
	repo := newMemoryRepository()
	created := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	repo.workloads["w1"] = WorkloadRef{ProviderID: "p1", LeaseID: 7, ConsumerID: strPtr("c1"), CreatedAt: created}
	var seen []Baseline
	price := func(_ Usage, b Baseline) (Charge, error) {
		seen = append(seen, b)
		return Charge{}, nil
	}
	accepted := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	signedAhead := accepted.Add(4 * time.Minute)

	first := AcceptRequest{
		ProviderID: "p1", WorkloadID: "w1", LeaseID: 7, Sequence: 1,
		PeriodStart: created, PeriodEnd: signedAhead,
		Totals:            Usage{CPUCoreSeconds: 10},
		WorkloadCreatedAt: created, AcceptedAt: accepted, Price: price,
	}
	if _, err := repo.AcceptEvidence(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	second := first
	second.Sequence = 2
	second.Totals = Usage{CPUCoreSeconds: 20}
	second.PeriodStart = signedAhead
	second.PeriodEnd = accepted.Add(time.Minute)
	second.AcceptedAt = accepted.Add(time.Minute)
	if _, err := repo.AcceptEvidence(context.Background(), second); err != nil {
		t.Fatal(err)
	}

	if len(seen) != 2 {
		t.Fatalf("priced %d statements, want 2", len(seen))
	}
	if seen[0].PreviousAcceptedAt != nil {
		t.Fatalf("first statement baseline = %v, want none", *seen[0].PreviousAcceptedAt)
	}
	if seen[1].PreviousAcceptedAt == nil || !seen[1].PreviousAcceptedAt.Equal(accepted) {
		t.Fatalf("second statement baseline = %v, want the acceptance time %v (not the signed %v)",
			seen[1].PreviousAcceptedAt, accepted, signedAhead)
	}
}

func strPtr(s string) *string { return &s }
