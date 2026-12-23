package blockchainbridge

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

// installGroup writes the ScheduledGroup value the chain stores once consumer
// placed req as a custodial group.
func installGroup(t *testing.T, chain *fakeScheduleChain, consumer [32]byte, req ReplicaGroupRequest, leases []uint64) {
	t.Helper()
	call, err := EncodeScheduleReplicaGroupCall(req, SpecVersionCustodialV1)
	if err != nil {
		t.Fatal(err)
	}
	requestHash := replicaGroupRequestHash(call)
	value := append([]byte{}, requestHash[:]...)
	value = append(value, CompactUint(uint64(len(req.WorkloadIDHashes)))...)
	for _, hash := range req.WorkloadIDHashes {
		value = append(value, hash[:]...)
	}
	value = append(value, CompactUint(uint64(len(leases)))...)
	for _, lease := range leases {
		value = binary.LittleEndian.AppendUint64(value, lease)
	}
	chain.put(ScheduledGroupStorageKey(consumer, req.GroupCommitment), value)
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
		installGroup(t, c, registrar.account, req, []uint64{1<<32 + 1, 1<<32 + 2})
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
	installGroup(t, chain, registrar.account, req, []uint64{7, 8})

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
	installGroup(t, chain, registrar.account, req, []uint64{9, 10})

	if _, err := registrar.ScheduleReplicaGroup(context.Background(), req, SpecVersionCustodialV1); err != nil {
		t.Fatalf("a recorded group must replay with the flag off: %v", err)
	}
}

func TestReplicaGroupReplayWithAnyOtherTermIsRefused(t *testing.T) {
	changes := map[string]func(*ReplicaGroupRequest){
		"replica set": func(r *ReplicaGroupRequest) {
			r.WorkloadIDHashes = [][32]byte{r.WorkloadIDHashes[0], {0xFF}}
		},
		"cpu":        func(r *ReplicaGroupRequest) { r.Shared.CPUMillicores++ },
		"duration":   func(r *ReplicaGroupRequest) { r.Shared.DurationBlocks++ },
		"profile":    func(r *ReplicaGroupRequest) { r.Shared.Profile++ },
		"zone":       func(r *ReplicaGroupRequest) { r.Shared.RequiredZone = "eu" },
		"reputation": func(r *ReplicaGroupRequest) { r.Shared.MinReputationBps = 1 },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			chain := &fakeScheduleChain{storage: map[string][]byte{}}
			registrar := newScheduleTestRegistrar(t, chain)
			registrar.EnableReplicaGroups(true)
			installGroup(t, chain, registrar.account, sampleGroupRequest(), []uint64{11, 12})

			changed := sampleGroupRequest()
			change(&changed)
			_, err := registrar.ScheduleReplicaGroup(context.Background(), changed, SpecVersionCustodialV1)
			if !errors.Is(err, ErrGroupCommitmentTaken) {
				t.Fatalf("err = %v, want ErrGroupCommitmentTaken", err)
			}
			if len(chain.submitted) != 0 {
				t.Fatalf("submitted %d extrinsics for a refused replay", len(chain.submitted))
			}
		})
	}
}

func TestReplicaGroupOfAnotherConsumerDoesNotTakeTheCommitment(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newScheduleTestRegistrar(t, chain)
	registrar.EnableReplicaGroups(true)
	enableFlag(chain, 1)
	req := sampleGroupRequest()
	installGroup(t, chain, providerAccount(0x55), req, []uint64{13, 14})
	chain.onSubmit = func(c *fakeScheduleChain) {
		installGroup(t, c, registrar.account, req, []uint64{15, 16})
	}

	decision, err := registrar.ScheduleReplicaGroup(context.Background(), req, SpecVersionCustodialV1)
	if err != nil {
		t.Fatal(err)
	}
	if len(decision.LeaseIDs) != 2 || decision.LeaseIDs[0] != 15 {
		t.Fatalf("leases = %v, want this account's own group", decision.LeaseIDs)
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
