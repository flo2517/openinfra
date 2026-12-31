package tenantclient

import (
	"bytes"
	"testing"
)

// TestEncodeQueueRegisterCallBytes pins the wire layout: pallet 24, call 0,
// then queue_id_hash and commitment as raw 32-byte arrays (66 bytes total).
func TestEncodeQueueRegisterCallBytes(t *testing.T) {
	var id, commitment [32]byte
	for i := range id {
		id[i] = byte(i + 1)
		commitment[i] = byte(0xA0 + i)
	}
	got := EncodeQueueRegisterCall(id, commitment)
	want := append([]byte{24, 0}, id[:]...)
	want = append(want, commitment[:]...)
	if len(got) != 66 {
		t.Fatalf("length = %d, want 66", len(got))
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("encoding mismatch:\n got %x\nwant %x", got, want)
	}
}

// TestQueueCallIndexesMatchPallet pins the call indexes to the pallet's
// #[pallet::call_index] values (register 0, update_commitment 1, retire 2, remove 3).
func TestQueueCallIndexesMatchPallet(t *testing.T) {
	if QueueRegistryPalletIndex != 24 {
		t.Fatalf("pallet index = %d, want 24", QueueRegistryPalletIndex)
	}
	if QueueRegisterCallIndex != 0 || QueueUpdateCommitmentCallIndex != 1 || QueueRetireCallIndex != 2 || QueueRemoveCallIndex != 3 {
		t.Fatalf("call indexes drifted from the pallet")
	}
}

func TestTheTwoLastCallsOfAQueueNameOnlyItsID(t *testing.T) {
	id := [32]byte{1, 2, 3}
	if got := EncodeQueueRetireCall(id); !bytes.Equal(got, append([]byte{24, 2}, id[:]...)) {
		t.Fatalf("retire = %x", got)
	}
	if got := EncodeQueueRemoveCall(id); !bytes.Equal(got, append([]byte{24, 3}, id[:]...)) {
		t.Fatalf("remove = %x", got)
	}
}
