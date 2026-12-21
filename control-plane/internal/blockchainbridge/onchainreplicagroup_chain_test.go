package blockchainbridge

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

// installGroup writes a ScheduledGroup value the way the chain stores it, with
// empty deliveries (the custodial shape). The deliveries are not read back by
// the bridge, so the empty vector is enough for these tests.
func installGroup(chain *fakeScheduleChain, commitment [32]byte, consumer [32]byte, hashes [][32]byte, leases []uint64) {
	value := append([]byte{}, consumer[:]...)
	value = append(value, CompactUint(uint64(len(hashes)))...)
	for _, hash := range hashes {
		value = append(value, hash[:]...)
	}
	value = append(value, CompactUint(uint64(len(leases)))...)
	for _, lease := range leases {
		value = binary.LittleEndian.AppendUint64(value, lease)
	}
	value = append(value, CompactUint(0)...) // deliveries: none (custodial)
	chain.put(ScheduledGroupStorageKey(commitment), value)
}

func sampleGroupRequest() ReplicaGroupRequest {
	var commitment [32]byte
	commitment[0] = 0xE0
	var a, b [32]byte
	a[0], b[0] = 0x0A, 0x0B
	return ReplicaGroupRequest{
		GroupCommitment:  commitment,
		WorkloadIDHashes: [][32]byte{a, b},
		Shared: ScheduleRequest{
			Profile:        1,
			CPUMillicores:  1000,
			RAMMB:          100,
			StorageGB:      10,
			DurationBlocks: 100,
		},
	}
}

func TestReplicaGroupIsRefusedWhileTheFlagIsOff(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newScheduleTestRegistrar(t, chain)
	enableFlag(chain, 1)
	_, err := registrar.ScheduleReplicaGroup(context.Background(), sampleGroupRequest(), SpecVersionCustodialV1)
	if !errors.Is(err, ErrReplicaGroupsDisabled) {
		t.Fatalf("err = %v, want ErrReplicaGroupsDisabled", err)
	}
	if len(chain.submitted) != 0 {
		t.Fatalf("submitted %d extrinsics while the flag is off", len(chain.submitted))
	}
}

func TestReplicaGroupReturnsTheFinalizedLeasesOnceFlagIsOn(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newScheduleTestRegistrar(t, chain)
	registrar.EnableReplicaGroups(true)
	req := sampleGroupRequest()
	enableFlag(chain, 1)
	chain.onSubmit = func(c *fakeScheduleChain) {
		installGroup(c, req.GroupCommitment, registrar.account, req.WorkloadIDHashes, []uint64{1<<32 + 1, 1<<32 + 2})
	}

	decision, err := registrar.ScheduleReplicaGroup(context.Background(), req, SpecVersionCustodialV1)
	if err != nil {
		t.Fatal(err)
	}
	if len(decision.LeaseIDs) != 2 || decision.LeaseIDs[0] != 1<<32+1 || decision.LeaseIDs[1] != 1<<32+2 {
		t.Fatalf("leases = %v", decision.LeaseIDs)
	}
	if decision.Consumer != registrar.account {
		t.Fatalf("consumer = %x", decision.Consumer)
	}
	if len(chain.submitted) != 1 {
		t.Fatalf("submitted %d extrinsics, want exactly one", len(chain.submitted))
	}
}

func TestReplicaGroupRetryReturnsTheRecordedGroupWithoutSubmitting(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newScheduleTestRegistrar(t, chain)
	registrar.EnableReplicaGroups(true)
	req := sampleGroupRequest()
	enableFlag(chain, 1)
	installGroup(chain, req.GroupCommitment, registrar.account, req.WorkloadIDHashes, []uint64{7, 8})

	decision, err := registrar.ScheduleReplicaGroup(context.Background(), req, SpecVersionCustodialV1)
	if err != nil {
		t.Fatal(err)
	}
	if len(decision.LeaseIDs) != 2 || decision.LeaseIDs[1] != 8 {
		t.Fatalf("leases = %v", decision.LeaseIDs)
	}
	if len(chain.submitted) != 0 {
		t.Fatalf("a retry submitted %d extrinsics", len(chain.submitted))
	}
}

func TestReplicaGroupReplayIsAnsweredEvenWhenTheFlagIsOff(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newScheduleTestRegistrar(t, chain)
	req := sampleGroupRequest()
	enableFlag(chain, 0)
	installGroup(chain, req.GroupCommitment, registrar.account, req.WorkloadIDHashes, []uint64{9, 10})

	if _, err := registrar.ScheduleReplicaGroup(context.Background(), req, SpecVersionCustodialV1); err != nil {
		t.Fatalf("a recorded group must replay with the flag off: %v", err)
	}
}

func TestReplicaGroupReplayWithAnotherReplicaSetIsRefused(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newScheduleTestRegistrar(t, chain)
	registrar.EnableReplicaGroups(true)
	req := sampleGroupRequest()
	installGroup(chain, req.GroupCommitment, registrar.account, req.WorkloadIDHashes, []uint64{11, 12})

	changed := req
	changed.WorkloadIDHashes = [][32]byte{req.WorkloadIDHashes[0], {0xFF}}
	_, err := registrar.ScheduleReplicaGroup(context.Background(), changed, SpecVersionCustodialV1)
	if !errors.Is(err, ErrGroupCommitmentTaken) {
		t.Fatalf("err = %v, want ErrGroupCommitmentTaken", err)
	}
	if len(chain.submitted) != 0 {
		t.Fatalf("submitted %d extrinsics for a refused replay", len(chain.submitted))
	}
}

func TestReplicaGroupRecordedForAnotherConsumerIsRefused(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newScheduleTestRegistrar(t, chain)
	req := sampleGroupRequest()
	installGroup(chain, req.GroupCommitment, providerAccount(0x55), req.WorkloadIDHashes, []uint64{13, 14})

	_, err := registrar.ScheduleReplicaGroup(context.Background(), req, SpecVersionCustodialV1)
	if !errors.Is(err, ErrWorkloadIDTaken) {
		t.Fatalf("err = %v, want ErrWorkloadIDTaken", err)
	}
}

func TestReplicaGroupNotFinalizedBeforeTheDeadlineIsReportedAsSuch(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newScheduleTestRegistrar(t, chain)
	registrar.EnableReplicaGroups(true)
	enableFlag(chain, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	_, err := registrar.ScheduleReplicaGroup(ctx, sampleGroupRequest(), SpecVersionCustodialV1)
	if !errors.Is(err, ErrScheduleNotFinalized) {
		t.Fatalf("err = %v, want ErrScheduleNotFinalized", err)
	}
	if len(chain.submitted) != 1 {
		t.Fatalf("submitted %d extrinsics, want one (the retry is the caller's)", len(chain.submitted))
	}
}
