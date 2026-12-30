package main

import (
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// The escrow's limits must equal the lease's reserved figures: a database lease reserves 501 millicores and 129 MB.
func TestEscrowLimitsMustMatchTheReservation(t *testing.T) {
	reserved := blockchainbridge.OnchainUsageLimits{CPUMillicores: 501, RAMMB: 129, StorageGB: 1}
	if err := checkEscrowLimitsAgainstSchedule(reserved, reserved); err != nil {
		t.Fatalf("equal figures must pass: %v", err)
	}
	wrong := blockchainbridge.OnchainUsageLimits{CPUMillicores: 500, RAMMB: 128, StorageGB: 1}
	err := checkEscrowLimitsAgainstSchedule(wrong, reserved)
	if err == nil {
		t.Fatal("figures that differ must be refused before anything is sent")
	}
	for _, want := range []string{"--cpu-millicores 501", "--ram-mb 129", "--storage-gb 1"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal lacks %q: %v", want, err)
		}
	}
}
