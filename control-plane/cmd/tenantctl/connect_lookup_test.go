package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/pkg/tenantclient"
)

// connectChain serves the finalized storage a lookup reads, from a fake JSON-RPC node.
func connectChain(t *testing.T, storage map[string][]byte) *tenantclient.Client {
	t.Helper()
	chain := &groupChain{storage: storage}
	server := httptest.NewServer(chain.handler(t))
	t.Cleanup(server.Close)
	client, err := connectClient(server.URL, false)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func membershipRecord(consumer [32]byte, slot byte) []byte {
	value := make([]byte, 0, 74)
	value = append(value, consumer[:]...)
	value = append(value, make([]byte, 32)...) // network tag
	value = append(value, slot, 0)             // slot, no published key
	return append(value, make([]byte, 8)...)   // deposit
}

func leaseRecord(consumer [32]byte, state byte, end uint32) []byte {
	value := make([]byte, 105)
	copy(value[32:64], consumer[:])
	value[104] = state
	binary.LittleEndian.PutUint32(value[100:104], end)
	return value
}

// The chain's head in these fakes is block 100 (0x64).
func TestConnectTakesTheAddressFromTheLeasesSlot(t *testing.T) {
	var account [32]byte
	account[0] = 1
	client := connectChain(t, map[string][]byte{
		blockchainbridge.MeshMembershipStorageKey(7): membershipRecord(account, 2),
	})
	address, head, err := addressOfLease(context.Background(), client, 7, account)
	if err != nil {
		t.Fatal(err)
	}
	if address != overlayAddress(2) || head != 100 {
		t.Fatalf("address %q at head %d", address, head)
	}
}

func TestConnectRefusesAnotherAccountsLease(t *testing.T) {
	var owner, other [32]byte
	owner[0], other[0] = 1, 2
	client := connectChain(t, map[string][]byte{
		blockchainbridge.MeshMembershipStorageKey(7): membershipRecord(owner, 2),
	})
	if _, _, err := addressOfLease(context.Background(), client, 7, other); err == nil || !strings.Contains(err.Error(), "not this account's") {
		t.Fatalf("another account's lease was accepted: %v", err)
	}
}

func TestConnectRefusesALeaseWithNoValidSlot(t *testing.T) {
	var account [32]byte
	account[0] = 1
	client := connectChain(t, map[string][]byte{
		blockchainbridge.MeshMembershipStorageKey(7): membershipRecord(account, 16),
	})
	if _, _, err := addressOfLease(context.Background(), client, 7, account); err == nil || !strings.Contains(err.Error(), "no valid slot") {
		t.Fatalf("a lease with slot 16 was accepted: %v", err)
	}
}

func TestConnectRefusesALeaseOutsideTheNetwork(t *testing.T) {
	var account [32]byte
	account[0] = 1
	client := connectChain(t, map[string][]byte{})
	if _, _, err := addressOfLease(context.Background(), client, 7, account); err == nil || !strings.Contains(err.Error(), "not in any network") {
		t.Fatalf("a lease outside the network was accepted: %v", err)
	}
}

// A lease the chain says is over is not listed as moved; an active one is.
func TestEndedLeasesAreLeftOutOfTheMoveReport(t *testing.T) {
	var account [32]byte
	account[0] = 1
	client := connectChain(t, map[string][]byte{
		blockchainbridge.LeaseStorageKey(7): leaseRecord(account, leaseStateActive, 500),
		blockchainbridge.LeaseStorageKey(8): leaseRecord(account, leaseStateActive, 90),
	})
	ctx := context.Background()
	over := func(lease uint64) bool {
		ended, err := leaseIsOver(ctx, client, lease)
		return err == nil && ended
	}
	dir := t.TempDir()
	if err := recordConnectedLease(dir, 7, "10.254.0.2"); err != nil {
		t.Fatal(err)
	}
	if err := recordConnectedLease(dir, 8, "10.254.0.2"); err != nil {
		t.Fatal(err)
	}
	if err := recordConnectedLease(dir, 9, "10.254.0.2"); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	r := movedReport{dir: dir, current: "10.254.0.5", line: "x", version: 1, notAfter: 2, over: over}
	if err := reportMovedContainers(r, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, "lease 7 ") {
		t.Fatalf("the active lease is not listed: %s", text)
	}
	if strings.Contains(text, "lease 8 ") || strings.Contains(text, "lease 9 ") {
		t.Fatalf("an ended or missing lease is listed: %s", text)
	}
}
