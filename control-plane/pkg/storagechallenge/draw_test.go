package storagechallenge

import (
	"slices"
	"testing"
)

// The vector of pallet-storage's the_challenge_draw_is_the_documented_hash.
func TestTheDrawIsThePallets(t *testing.T) {
	var node, seed Hash
	for i := range node {
		node[i], seed[i] = 0x11, 0x22
	}
	var drawn []uint64
	for window := range uint64(100) {
		if Drawn(node, window, seed) {
			drawn = append(drawn, window)
		}
	}
	if !slices.Equal(drawn, []uint64{4, 8, 37, 57, 80}) {
		t.Fatalf("drawn %v", drawn)
	}
}
