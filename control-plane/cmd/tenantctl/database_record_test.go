package main

import (
	"strings"
	"testing"

	"github.com/openinfra/network/pkg/tenantclient"
)

// A lease with no recorded end reason is not proven to have ended, so its record is not removed: the check fails
// closed when the key returns nothing, and names a cancelled lease on its own.
func TestRemovalEndCheckFailsClosed(t *testing.T) {
	err := removalEndCheck(7, 0, false)
	if err == nil || !strings.Contains(err.Error(), "nothing is removed") {
		t.Fatalf("a missing end reason must refuse removal, got %v", err)
	}
	err = removalEndCheck(7, tenantclient.EndReasonCancelledBeforeStart, true)
	if err == nil || !strings.Contains(err.Error(), "cancelled before it started") {
		t.Fatalf("a cancelled lease must be named, got %v", err)
	}
	if err := removalEndCheck(7, tenantclient.EndReasonTermOver, true); err != nil {
		t.Fatalf("a lease whose term is over may be removed, got %v", err)
	}
}
