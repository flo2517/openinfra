package blockchainbridge

import (
	"context"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
)

func TestLeaseAtFinalizedHeadReadsTheCapturedLease(t *testing.T) {
	fk, _, _ := capturedFake(t, 301)
	client := fakeClient(t, fk)
	got, err := client.LeaseAtFinalizedHead(context.Background(), 4294967296)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != "completed" || got.Provider == ([32]byte{}) || got.Head == 0 || len(got.Genesis) != 66 || len(got.HeadHash) != 66 ||
		!reflect.DeepEqual(got.ProviderKeys, [][32]byte{got.Provider}) {
		t.Fatalf("unexpected reading: %+v", got)
	}
	if _, err := client.LeaseAtFinalizedHead(context.Background(), 12345); err == nil {
		t.Fatal("a lease that does not exist must be an error, not an empty value")
	}
}

func TestLeaseAtFinalizedHeadReadsEveryKeyOfTheProvider(t *testing.T) {
	fk, _, _ := capturedFake(t, 301)
	client := fakeClient(t, fk)
	lease, err := client.LeaseAtFinalizedHead(context.Background(), 4294967296)
	if err != nil {
		t.Fatal(err)
	}
	past, present := [32]byte{1}, [32]byte{2}
	blocks := strings.Repeat("00", 8)
	fk.storage[mapStorageKey("Keys", "Rotations", lease.Provider)] = "0x02000000"
	fk.storage[currentKeyStorageKey(lease.Provider)] = "0x" + hex.EncodeToString(present[:])
	fk.storage[keyHistoryStorageKey(lease.Provider, 0)] = "0x" + hex.EncodeToString(lease.Provider[:]) + blocks
	if _, err := client.LeaseAtFinalizedHead(context.Background(), 4294967296); err == nil {
		t.Fatal("a missing key record must be an error")
	}
	fk.storage[keyHistoryStorageKey(lease.Provider, 1)] = "0x" + hex.EncodeToString(past[:]) + blocks
	got, err := client.LeaseAtFinalizedHead(context.Background(), 4294967296)
	if err != nil {
		t.Fatal(err)
	}
	if want := [][32]byte{lease.Provider, present, past}; !reflect.DeepEqual(got.ProviderKeys, want) {
		t.Fatalf("keys %x, want %x", got.ProviderKeys, want)
	}
}
