package eventlog

import (
	"testing"
	"time"
)

// One provider's refusals fill neither the table nor another provider's share.
func TestRefusalBudgetIsPerProviderAndPerWindow(t *testing.T) {
	var budget refusalBudget
	now := time.Unix(1_800_000_000, 0)
	for i := range maxRefusalRows + 2 {
		allowed, first := budget.take("a", now)
		if allowed != (i < maxRefusalRows) || first != (i == maxRefusalRows) {
			t.Fatalf("refusal %d: allowed=%v first=%v", i, allowed, first)
		}
	}
	if allowed, _ := budget.take("b", now); !allowed {
		t.Fatal("another provider has its own share")
	}
	if allowed, _ := budget.take("a", now.Add(refusalWindow)); !allowed {
		t.Fatal("the next window starts again")
	}
}
