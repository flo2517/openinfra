package main

import (
	"os"
	"testing"
)

// The runtime writes this file from its real ResourceOffer
// (blockchain/runtime/src/golden_fixtures.rs), so a new field fails here
// instead of in every suite that waits for an offer.
func TestTheRuntimesOwnOfferDecodes(t *testing.T) {
	offer, err := os.ReadFile("../../../../control-plane/internal/blockchainbridge/testdata/offer.bin")
	if err != nil {
		t.Fatal(err)
	}
	cpu, ram, storage, err := decodeResourceOfferShape(offer)
	if err != nil || cpu == 0 || ram == 0 || storage == 0 {
		t.Fatalf("cpu %d, ram %d, storage %d, error %v", cpu, ram, storage, err)
	}
	for cut := range offer {
		if _, _, _, err := decodeResourceOfferShape(offer[:cut]); err == nil {
			t.Errorf("an offer cut at %d of %d bytes was accepted", cut, len(offer))
		}
	}
	if _, _, _, err := decodeResourceOfferShape(append(offer, 0)); err == nil {
		t.Error("an offer with a byte too many was accepted")
	}
}
