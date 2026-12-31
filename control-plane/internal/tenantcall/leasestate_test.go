package tenantcall

import (
	"errors"
	"os"
	"testing"
)

// The committed fixture is generated from the runtime's own Lease type.
const leaseFixture = "../../../provider-agent/crates/agent-chain/testdata/runtime-fixtures/lease.bin"

func TestTheCommittedLeaseFixtureDecodes(t *testing.T) {
	b, err := os.ReadFile(leaseFixture)
	if err != nil {
		t.Fatal(err)
	}
	l, err := DecodeLease(b)
	if err != nil {
		t.Fatal(err)
	}
	if l.Provider[0] != 0x11 || l.Consumer[0] != 0x22 || l.ResourceHash[0] != 0x33 {
		t.Fatalf("fields in the wrong place: %+v", l)
	}
	if l.Start != 100 || l.End != 200 || l.State != LeaseActive {
		t.Fatalf("start %d end %d state %d", l.Start, l.End, l.State)
	}
}

func TestAWrongLengthOrStateIsRefused(t *testing.T) {
	b, _ := os.ReadFile(leaseFixture)
	if _, err := DecodeLease(b[:104]); err == nil {
		t.Fatal("a short record must be refused")
	}
	b[104] = 9
	if _, err := DecodeLease(b); err == nil {
		t.Fatal("an unknown state must be refused")
	}
}

func TestAnUnknownRuntimeIsRefused(t *testing.T) {
	if err := CheckRuntime(29, 18); err != nil {
		t.Fatalf("the committed runtime must pass: %v", err)
	}
	if err := CheckRuntime(32, 21); err != nil {
		t.Fatalf("the runtime on main after #721 must pass: %v", err)
	}
	if err := CheckRuntime(35, 22); err != nil {
		t.Fatalf("spec 35 / tx 22 is the runtime after #746: %v", err)
	}
	if err := CheckRuntime(36, 23); err != nil {
		t.Fatalf("spec 36 / tx 23 adds schedule_replica_group and must pass: %v", err)
	}
	if err := CheckRuntime(37, 24); err != nil {
		t.Fatalf("spec 37 / tx 24 adds the mesh and must pass: %v", err)
	}
	if err := CheckRuntime(38, 25); err != nil {
		t.Fatalf("spec 38 / tx 25 adds the gateways, GPUs, storage, queues and write epoch and must pass: %v", err)
	}
	if err := CheckRuntime(39, 26); err != nil {
		t.Fatalf("spec 39 / tx 26 re-encodes no call and must pass: %v", err)
	}
	if err := CheckRuntime(40, 26); err != nil {
		t.Fatalf("spec 40 / tx 26 re-encodes no call and must pass: %v", err)
	}
	if err := CheckRuntime(41, 26); err != nil {
		t.Fatalf("spec 41 / tx 26 re-encodes no call and must pass: %v", err)
	}
	if err := CheckRuntime(42, 27); err != nil {
		t.Fatalf("spec 42 / tx 27 removes submit_proof and must pass: %v", err)
	}
	if err := CheckRuntime(43, 27); err != nil {
		t.Fatalf("spec 43 / tx 27 changes no call and must pass: %v", err)
	}
	if err := CheckRuntime(44, 28); err != nil {
		t.Fatalf("spec 44 / tx 28 adds the storage commitments and must pass: %v", err)
	}
	if err := CheckRuntime(45, 29); err != nil {
		t.Fatalf("spec 45 / tx 29 re-encodes no tenant call and must pass: %v", err)
	}
	if err := CheckRuntime(46, 29); err != nil {
		t.Fatalf("spec 46 / tx 29 changes no call and must pass: %v", err)
	}
	if err := CheckRuntime(49, 30); err != nil {
		t.Fatalf("spec 49 / tx 30 adds the authorities' calls and must pass: %v", err)
	}
	if err := CheckRuntime(50, 31); err != nil {
		t.Fatalf("spec 50 / tx 31 adds queue_registry.remove and must pass: %v", err)
	}
	if err := CheckRuntime(49, 29); !errors.Is(err, ErrUnknownRuntime) {
		t.Fatalf("spec 49 / tx 29 is not a runtime: %v", err)
	}
	for _, spec := range []uint32{47, 48} {
		if err := CheckRuntime(spec, 29); err != nil {
			t.Fatalf("spec %d / tx 29 changes no call and must pass: %v", spec, err)
		}
	}
	if err := CheckRuntime(45, 28); !errors.Is(err, ErrUnknownRuntime) {
		t.Fatalf("spec 45 / tx 28 is not a runtime: %v", err)
	}
	if err := CheckRuntime(44, 27); !errors.Is(err, ErrUnknownRuntime) {
		t.Fatalf("spec 44 / tx 27 is not a runtime: %v", err)
	}
	if err := CheckRuntime(43, 26); !errors.Is(err, ErrUnknownRuntime) {
		t.Fatalf("an unknown runtime must be refused: %v", err)
	}
}

// C1: LEASE_ENDED needs the record's end at or before the anchor, and a lease
// that is not Created.
func TestLeaseEndedHoldsOnlyForAStartedLeaseAtItsEnd(t *testing.T) {
	active := Lease{State: LeaseActive, End: 200}
	if LeaseEndedHolds(active, 199) {
		t.Fatal("before the end must not pass")
	}
	if !LeaseEndedHolds(active, 200) {
		t.Fatal("at the end with the lease still Active must pass")
	}
	created := Lease{State: LeaseCreated, End: 200}
	if LeaseEndedHolds(created, 300) {
		t.Fatal("a Created lease whose end was pulled to now must not pass")
	}
}
