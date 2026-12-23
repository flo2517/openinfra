package tenantclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

func TestMeshCallsGoldenBytes(t *testing.T) {
	var tag [32]byte
	tag[0], tag[31] = 0xaa, 0xbb
	want := append([]byte{22, 0, 7, 0, 0, 0, 0, 0, 0, 0}, tag[:]...)
	if got := EncodeJoinNetworkCall(7, tag); !bytes.Equal(got, want) {
		t.Fatalf("join_network = %x, want %x", got, want)
	}
	if got, want := EncodeLeaveNetworkCall(7), []byte{22, 1, 7, 0, 0, 0, 0, 0, 0, 0}; !bytes.Equal(got, want) {
		t.Fatalf("leave_network = %x, want %x", got, want)
	}
}

func TestMeshSlotsDecodeByPosition(t *testing.T) {
	// Three slots: lease 5, empty, lease 9.
	value := []byte{3 << 2, 1, 5, 0, 0, 0, 0, 0, 0, 0, 0, 1, 9, 0, 0, 0, 0, 0, 0, 0}
	slots, err := decodeMeshSlots(value)
	if err != nil {
		t.Fatal(err)
	}
	if len(slots) != 3 || *slots[0] != 5 || slots[1] != nil || *slots[2] != 9 {
		t.Fatalf("slots = %v", slots)
	}
	for _, bad := range [][]byte{nil, {17 << 2}, {1 << 2}, {1 << 2, 2}, {0, 0}, value[:len(value)-1]} {
		if _, err := decodeMeshSlots(bad); err == nil {
			t.Fatalf("decoded %x", bad)
		}
	}
}

func membershipBytes(consumer, tag [32]byte, slot byte, key bool) []byte {
	value := append(append(append([]byte{}, consumer[:]...), tag[:]...), slot, 0)
	if key {
		value[len(value)-1] = 1
		value = append(value, make([]byte, 32)...)
	}
	return append(value, make([]byte, 8)...)
}

func leaseBytes(consumer [32]byte) []byte {
	value := make([]byte, 105)
	copy(value[32:64], consumer[:])
	binary.LittleEndian.PutUint32(value[100:104], 1000)
	value[104] = 1
	return value
}

// The refusals the chain would make are named before anything is signed, and
// a membership already as asked submits nothing.
func TestJoinNetworkChecksBeforeSigning(t *testing.T) {
	ctx := context.Background()
	chain := newFakeChain()
	server := httptest.NewServer(chain.handler())
	defer server.Close()
	client, err := NewClient(server.URL, bytes.Repeat([]byte{0x42}, 32), http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	tag, err := client.MeshNetworkTag("prod")
	if err != nil {
		t.Fatal(err)
	}
	other, _ := client.MeshNetworkTag("staging")

	if _, err := client.JoinNetwork(ctx, 7, tag, time.Second); err == nil {
		t.Fatal("joined with a lease that does not exist")
	}
	chain.storage[blockchainbridge.LeaseStorageKey(7)] = leaseBytes([32]byte{9})
	if _, err := client.JoinNetwork(ctx, 7, tag, time.Second); !errors.Is(err, ErrConsumerMismatch) {
		t.Fatalf("another tenant's lease: %v", err)
	}
	chain.storage[blockchainbridge.LeaseStorageKey(7)] = leaseBytes(client.Account())
	if _, err := client.JoinNetwork(ctx, 7, tag, time.Second); err == nil {
		t.Fatal("joined a lease with no delivery mailbox")
	}

	chain.storage[blockchainbridge.MeshMembershipStorageKey(7)] = membershipBytes(client.Account(), tag, 3, true)
	membership, err := client.JoinNetwork(ctx, 7, tag, time.Second)
	if err != nil || membership.Slot != 3 || !membership.KeyPublished {
		t.Fatalf("already a member: %+v, %v", membership, err)
	}
	if _, err := client.JoinNetwork(ctx, 7, other, time.Second); err == nil {
		t.Fatal("moved a lease between networks")
	}
	if err := client.LeaveNetwork(ctx, 8, time.Second); err != nil {
		t.Fatalf("leaving no network: %v", err)
	}
	if len(chain.submitted) != 0 {
		t.Fatalf("%d extrinsics were signed", len(chain.submitted))
	}

	// With everything in place the call is submitted, and only finalized
	// state counts: this chain never shows the change.
	if err := client.LeaveNetwork(ctx, 7, time.Millisecond); !errors.Is(err, ErrTimedOut) {
		t.Fatalf("leave on a chain that does not move: %v", err)
	}
	if len(chain.submitted) != 1 {
		t.Fatalf("%d extrinsics submitted, want 1", len(chain.submitted))
	}
}

// The tag follows the wallet: the same one gives it back anywhere, another
// cannot reach it from the name.
func TestMeshNetworkTagFollowsTheWallet(t *testing.T) {
	tagOf := func(seed byte, name string) string {
		client, err := NewClient("http://127.0.0.1:1", bytes.Repeat([]byte{seed}, 32), http.DefaultClient)
		if err != nil {
			t.Fatal(err)
		}
		tag, err := client.MeshNetworkTag(name)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(tag[:])
	}
	// Computed apart from this code, so that the derivation cannot drift.
	const want = "ccd8808d2e38193d4bfe1351ebfc86a9284dedc6decc57e8b97ecd4bed9eb6b4"
	if got := tagOf(0x42, "prod"); got != want {
		t.Fatalf("tag = %s, want %s", got, want)
	}
	if tagOf(0x42, "prod") != tagOf(0x42, "prod") {
		t.Fatal("one wallet, one name, two tags")
	}
	if tagOf(0x43, "prod") == tagOf(0x42, "prod") {
		t.Fatal("two wallets share a tag")
	}
	if tagOf(0x42, "staging") == tagOf(0x42, "prod") {
		t.Fatal("two names share a tag")
	}
	client, err := NewClient("http://127.0.0.1:1", bytes.Repeat([]byte{1}, 32), http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", strings.Repeat("n", 65)} {
		if _, err := client.MeshNetworkTag(bad); err == nil {
			t.Fatalf("accepted a name of %d bytes", len(bad))
		}
	}
}
