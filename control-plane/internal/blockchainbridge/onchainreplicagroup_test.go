package blockchainbridge

import (
	"bytes"
	"testing"
)

// The golden vectors are written out byte by byte from the pallet's argument
// order, not produced by the encoder, so a layout change breaks these tests.
func TestEncodeScheduleReplicaGroupCallGoldenVector(t *testing.T) {
	var commitment, first, second [32]byte
	commitment[0] = 0xC0
	first[0] = 0x01
	second[0] = 0x02
	req := ReplicaGroupRequest{
		GroupCommitment:  commitment,
		WorkloadIDHashes: [][32]byte{first, second},
		Shared: ScheduleRequest{
			Profile:        1,
			CPUMillicores:  1000,
			RAMMB:          100,
			StorageGB:      10,
			DurationBlocks: 100,
		},
	}
	got, err := EncodeScheduleReplicaGroupCall(req, SpecVersionCustodialV1)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	want := []byte{19, 5}
	want = append(want, commitment[:]...)
	want = append(want, 0x08) // compact(2) replicas
	want = append(want, first[:]...)
	want = append(want, second[:]...)
	want = append(want, 0x00)                     // compact(0) deliveries (custodial)
	want = append(want, 1)                        // profile
	want = append(want, 0xe8, 0x03, 0, 0)         // cpu 1000 u32 LE
	want = append(want, 100, 0, 0, 0, 0, 0, 0, 0) // ram 100 u64 LE
	want = append(want, 10, 0, 0, 0, 0, 0, 0, 0)  // storage 10 u64 LE
	want = append(want, 0)                        // gpu 0 (ADR-054)
	want = append(want, 0)                        // zone: compact(0)
	want = append(want, 0, 0)                     // min reputation 0 u16 LE
	want = append(want, 0)                        // requires_vm
	want = append(want, 100, 0, 0, 0)             // duration 100 u32 LE
	want = append(want, SpecVersionCustodialV1)   // spec_version 1
	if !bytes.Equal(got, want) {
		t.Fatalf("custodial encoding drifted:\n got  %x\n want %x", got, want)
	}
}

func TestEncodeScheduleReplicaGroupCallTenantV2Deliveries(t *testing.T) {
	var commitment, first, second [32]byte
	commitment[0] = 0xC0
	first[0] = 0x01
	second[0] = 0x02
	locatorA := bytes.Repeat([]byte{0xAA}, 128)
	locatorB := bytes.Repeat([]byte{0xBB}, 128)
	req := ReplicaGroupRequest{
		GroupCommitment:  commitment,
		WorkloadIDHashes: [][32]byte{first, second},
		// Replica 0 has two locators, replica 1 has one.
		Deliveries: [][][]byte{{locatorA, locatorB}, {locatorB}},
		Shared: ScheduleRequest{
			Profile:        1,
			CPUMillicores:  1000,
			RAMMB:          100,
			StorageGB:      10,
			GPUCount:       2,
			DurationBlocks: 100,
		},
	}
	got, err := EncodeScheduleReplicaGroupCall(req, SpecVersionTenantV2)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	want := []byte{19, 5}
	want = append(want, commitment[:]...)
	want = append(want, 0x08)
	want = append(want, first[:]...)
	want = append(want, second[:]...)
	want = append(want, 0x08)        // compact(2) deliveries
	want = append(want, 0x08)        // compact(2) locators for replica 0
	want = append(want, locatorA...) // locator 0
	want = append(want, locatorB...) // locator 1
	want = append(want, 0x04)        // compact(1) locator for replica 1
	want = append(want, locatorB...)
	want = append(want, 1)
	want = append(want, 0xe8, 0x03, 0, 0)
	want = append(want, 100, 0, 0, 0, 0, 0, 0, 0)
	want = append(want, 10, 0, 0, 0, 0, 0, 0, 0)
	want = append(want, 2) // gpu
	want = append(want, 0)
	want = append(want, 0, 0)
	want = append(want, 0)
	want = append(want, 100, 0, 0, 0)
	want = append(want, SpecVersionTenantV2)
	if !bytes.Equal(got, want) {
		t.Fatalf("v2 encoding drifted")
	}
}

func TestEncodeScheduleReplicaGroupCallRefusesBadShapes(t *testing.T) {
	ok := ReplicaGroupRequest{
		WorkloadIDHashes: [][32]byte{{1}},
		Shared:           ScheduleRequest{DurationBlocks: 1},
	}
	if _, err := EncodeScheduleReplicaGroupCall(ok, 3); err == nil {
		t.Error("an unknown spec version must be refused")
	}
	empty := ok
	empty.WorkloadIDHashes = nil
	if _, err := EncodeScheduleReplicaGroupCall(empty, SpecVersionCustodialV1); err == nil {
		t.Error("an empty group must be refused")
	}
	dup := ok
	dup.WorkloadIDHashes = [][32]byte{{1}, {1}}
	if _, err := EncodeScheduleReplicaGroupCall(dup, SpecVersionCustodialV1); err == nil {
		t.Error("a duplicate replica hash must be refused")
	}
	tooMany := ok
	tooMany.WorkloadIDHashes = make([][32]byte, MaxReplicasPerGroup+1)
	for i := range tooMany.WorkloadIDHashes {
		tooMany.WorkloadIDHashes[i][0] = byte(i + 1)
	}
	if _, err := EncodeScheduleReplicaGroupCall(tooMany, SpecVersionCustodialV1); err == nil {
		t.Error("more replicas than the bound must be refused")
	}
	custodialWithDeliveries := ok
	custodialWithDeliveries.Deliveries = [][][]byte{{bytes.Repeat([]byte{1}, 128)}}
	if _, err := EncodeScheduleReplicaGroupCall(custodialWithDeliveries, SpecVersionCustodialV1); err == nil {
		t.Error("a custodial group with deliveries must be refused")
	}
	wrongCount := ReplicaGroupRequest{
		WorkloadIDHashes: [][32]byte{{1}, {2}},
		Deliveries:       [][][]byte{{}},
		Shared:           ScheduleRequest{DurationBlocks: 1},
	}
	if _, err := EncodeScheduleReplicaGroupCall(wrongCount, SpecVersionTenantV2); err == nil {
		t.Error("a delivery vector of the wrong length must be refused")
	}
	noDeliveries := ok
	if _, err := EncodeScheduleReplicaGroupCall(noDeliveries, SpecVersionTenantV2); err == nil {
		t.Error("a tenant-signed group with no deliveries must be refused")
	}
	emptyDelivery := ReplicaGroupRequest{
		WorkloadIDHashes: [][32]byte{{1}, {2}},
		Deliveries:       [][][]byte{{bytes.Repeat([]byte{1}, 128)}, {}},
		Shared:           ScheduleRequest{DurationBlocks: 1},
	}
	if _, err := EncodeScheduleReplicaGroupCall(emptyDelivery, SpecVersionTenantV2); err == nil {
		t.Error("a replica with an empty delivery must be refused")
	}
	shortLocator := ReplicaGroupRequest{
		WorkloadIDHashes: [][32]byte{{1}},
		Deliveries:       [][][]byte{{make([]byte, 127)}},
		Shared:           ScheduleRequest{DurationBlocks: 1},
	}
	if _, err := EncodeScheduleReplicaGroupCall(shortLocator, SpecVersionTenantV2); err == nil {
		t.Error("a locator that is not 128 bytes must be refused")
	}
}
