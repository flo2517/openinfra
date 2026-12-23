package tenantclient

import (
	"bytes"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// The schedule_workload call's required_zone must carry the zone the caller set.
// A silent empty zone would let the scheduler place the lease on any provider
// (the pallet excludes only when required_zone is non-empty).
//
// Layout before the zone: pallet and call index (2), spec hash (32), profile (1),
// cpu u32 (4), ram u64 (8), storage u64 (8) = 55 bytes.
func TestEncodedCallCarriesTheRequiredZone(t *testing.T) {
	const zone = "e2e-92-zone"
	p := ScheduleParams{
		Profile:          0,
		CPUMillicores:    1000,
		RAMMB:            512,
		StorageGB:        1,
		Zone:             zone,
		DurationBlocks:   600,
		DeliveryLocators: []string{"http://127.0.0.1:28081/x"},
	}
	call, err := EncodeScheduleWorkloadCall(p)
	if err != nil {
		t.Fatal(err)
	}
	const zoneAt = 2 + 32 + 1 + 4 + 8 + 8 + 1 // profile, then requirements: cpu, ram, storage, gpu
	want := append(append([]byte{}, blockchainbridge.CompactUint(uint64(len(zone)))...), zone...)
	if got := call[zoneAt : zoneAt+len(want)]; !bytes.Equal(got, want) {
		t.Fatalf("required_zone bytes = %x, want %x", got, want)
	}
}

// An empty Zone is encoded as a zero-length zone, which the pallet reads as "no constraint".
func TestEncodedCallWithoutAZoneHasAnEmptyZoneField(t *testing.T) {
	call, err := EncodeScheduleWorkloadCall(ScheduleParams{
		Profile: 0, DeliveryLocators: []string{"http://127.0.0.1:28081/x"},
	})
	if err != nil {
		t.Fatal(err)
	}
	const zoneAt = 2 + 32 + 1 + 4 + 8 + 8 + 1 // profile, then requirements: cpu, ram, storage, gpu
	if call[zoneAt] != 0 {
		t.Fatalf("zone length byte = %d, want 0", call[zoneAt])
	}
}
