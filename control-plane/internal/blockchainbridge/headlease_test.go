package blockchainbridge

import (
	"context"
	"testing"
)

func TestLeaseAtFinalizedHeadReadsTheCapturedLease(t *testing.T) {
	fk, _, _ := capturedFake(t, 301)
	client := fakeClient(t, fk)
	got, err := client.LeaseAtFinalizedHead(context.Background(), 4294967296)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != "completed" || got.Provider == ([32]byte{}) || got.Head == 0 || len(got.Genesis) != 66 {
		t.Fatalf("unexpected reading: %+v", got)
	}
	if _, err := client.LeaseAtFinalizedHead(context.Background(), 12345); err == nil {
		t.Fatal("a lease that does not exist must be an error, not an empty value")
	}
}
