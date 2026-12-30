package blockchainbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
)

// LJ8: only a Created lease can be cancelled or abandoned. An Active lease with
// no deployment confirmation is completed by EndStoppedLease instead, so the
// release must submit nothing: the chain refuses a cancel for it.
func TestReleaseOfAnActiveLeaseSubmitsNothing(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}, head: 900 + cancelFeeWindowBlocks + 100}
	registrar := newScheduleTestRegistrar(t, chain)
	chain.put(leaseStorageKey(releaseLease), leaseStorageRecord(providerAccount(0x11), registrar.account, [32]byte{4}, leaseStateActive))
	installSchedulingRecord(chain, releaseLease, 900)
	// If a cancel were submitted, the record would clear, so the release ends
	// and the test fails on the submission instead of waiting forever.
	chain.onSubmit = func(c *fakeScheduleChain) { c.del(ScheduledLeasesStorageKey(releaseLease)) }

	result, err := registrar.ReleaseUnstartedLease(context.Background(), releaseLease)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != ReleaseLeaseStarted || len(chain.submitted) != 0 {
		t.Fatalf("outcome %v with %d submissions, want %v with none", result.Outcome, len(chain.submitted), ReleaseLeaseStarted)
	}
}

// LJ7: after a key rotation the bridge acts for an account that differs from its
// raw key. A lease's consumer is that account, so the cancel must apply to it.
func TestReleaseCancelsAfterARotationWhenTheConsumerIsTheActingAccount(t *testing.T) {
	acting := providerAccount(0x77)
	chain := &fakeScheduleChain{storage: map[string][]byte{}, head: 900 + cancelFeeWindowBlocks}
	registrar := newScheduleTestRegistrar(t, chain)
	registrar.actsFor = &acting
	chain.put(leaseStorageKey(releaseLease), leaseStorageRecord(providerAccount(0x11), acting, [32]byte{4}, leaseStateCreated))
	installSchedulingRecord(chain, releaseLease, 900)
	chain.onSubmit = func(c *fakeScheduleChain) { c.del(ScheduledLeasesStorageKey(releaseLease)) }

	result, err := registrar.ReleaseUnstartedLease(context.Background(), releaseLease)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != ReleaseReleased || len(chain.submitted) != 1 {
		t.Fatalf("outcome %v with %d submissions, want %v with one cancel", result.Outcome, len(chain.submitted), ReleaseReleased)
	}
	want := binary.LittleEndian.AppendUint64([]byte{schedulingPalletIndex, cancelUnstartedLeaseCallIndex}, releaseLease)
	if !bytes.Contains(chain.submitted[0], want) {
		t.Fatalf("submitted extrinsic is not cancel_unstarted_lease(%d)", releaseLease)
	}
}
