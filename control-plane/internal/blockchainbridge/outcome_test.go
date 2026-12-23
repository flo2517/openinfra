package blockchainbridge

import "testing"

// The names are pinned to the pallet source order: a reordered Error enum
// would name the wrong variant, so these checks fail first.
func TestModuleErrorNamesEscrowVariantsInSourceOrder(t *testing.T) {
	cases := map[byte]string{
		0:  "Escrow.Paused",
		10: "Escrow.InvalidSignature",
		24: "Escrow.PayoutExceedsCap",
		31: "Escrow.QuarantinedEscrowNotFound",
	}
	for code, want := range cases {
		if got := moduleErrorName(escrowPalletIndex, code); got != want {
			t.Fatalf("escrow code %d: got %q, want %q", code, got, want)
		}
	}
	if got := moduleErrorName(escrowPalletIndex, 200); got != "pallet 17 error 200" {
		t.Fatalf("an unknown code keeps its raw form, got %q", got)
	}
	if got := moduleErrorName(rewardsPalletIndex, 0); got != "Rewards.LeaseAlreadyRewarded" {
		t.Fatalf("rewards naming, got %q", got)
	}
	if got := moduleErrorName(21, 1); got != "Governance.BelowBootstrapFloor" {
		t.Fatalf("governance naming kept, got %q", got)
	}
}
