package blockchainbridge_test

import (
	"bytes"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/tenantclient"
)

// The bridge's schedule_workload encoder and internal/tenantclient's were
// written independently (the tenant client cannot be imported by the bridge:
// it imports the bridge). Pinning them against each other, for the one shape
// both can produce (v2, no delivery locators), makes a drift in either a
// build failure -- on top of each one's own pins to the runtime source.
func TestScheduleWorkloadEncodersAgreeWithTheTenantClient(t *testing.T) {
	var hash [32]byte
	for i := range hash {
		hash[i] = byte(i)
	}
	bridge, err := blockchainbridge.EncodeScheduleWorkloadCall(blockchainbridge.ScheduleRequest{
		WorkloadIDHash:   hash,
		Profile:          3,
		CPUMillicores:    2500,
		RAMMB:            4096,
		StorageGB:        50,
		RequiredZone:     "us-east",
		MinReputationBps: 7000,
		RequiresVM:       true,
		DurationBlocks:   600,
	}, blockchainbridge.SpecVersionTenantV2)
	if err != nil {
		t.Fatal(err)
	}
	tenant, err := tenantclient.EncodeScheduleWorkloadCall(tenantclient.ScheduleParams{
		SpecHash:         hash,
		Profile:          3,
		CPUMillicores:    2500,
		RAMMB:            4096,
		StorageGB:        50,
		Zone:             "us-east",
		MinReputationBps: 7000,
		RequiresVM:       true,
		DurationBlocks:   600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bridge, tenant) {
		t.Fatalf("the two schedule_workload encoders disagree:\n bridge %x\n tenant %x", bridge, tenant)
	}
}
