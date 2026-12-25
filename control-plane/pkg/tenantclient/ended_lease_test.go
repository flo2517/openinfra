package tenantclient

import "testing"

// A lease that has ended is refused before any envelope is sent: the mailbox would answer 409 for it.
func TestAnEndedLeaseIsRefusedBeforeDelivery(t *testing.T) {
	for _, state := range []byte{LeaseStateCompleted, 3, 4} {
		if err := refuseEndedLease(FinalizedLease{State: state}, 7); err == nil {
			t.Fatalf("state %d passed", state)
		}
	}
	if err := refuseEndedLease(FinalizedLease{State: LeaseStateActive}, 7); err != nil {
		t.Fatalf("an active lease was refused: %v", err)
	}
	if err := refuseEndedLease(FinalizedLease{State: LeaseStateCreated}, 7); err != nil {
		t.Fatalf("a placed lease was refused: %v", err)
	}
}
