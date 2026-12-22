package tenantclient

import (
	"bytes"
	"strings"
	"testing"
)

// request_completion(7) = pallet 12, call 2, lease id 7 as LE u64.
func TestEncodeRequestCompletionCallGoldenBytes(t *testing.T) {
	got := EncodeRequestCompletionCall(7)
	want := []byte{12, 2, 7, 0, 0, 0, 0, 0, 0, 0}
	if !bytes.Equal(got, want) {
		t.Fatalf("EncodeRequestCompletionCall(7) = %x, want %x", got, want)
	}
}

// A Created lease cannot be stopped: the error says so, names the timeout and keeps the
// resource for a later destroy. Active and Completed pass this check (the chain decides).
func TestCheckStoppableRefusesACreatedLeaseWithTheTimeout(t *testing.T) {
	err := checkStoppable(9, LeaseStateCreated)
	if err == nil {
		t.Fatal("a Created lease must be refused")
	}
	for _, want := range []string{"still Created", "4096 blocks", "destroy again"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not mention %q", err, want)
		}
	}
	for _, state := range []byte{LeaseStateActive, LeaseStateCompleted} {
		if err := checkStoppable(9, state); err != nil {
			t.Fatalf("state %d refused: %v", state, err)
		}
	}
}
