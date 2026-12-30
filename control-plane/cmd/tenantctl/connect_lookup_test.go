package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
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

func leaseRecord(consumer [32]byte, state byte, end uint32) []byte {
	value := make([]byte, 105)
	copy(value[32:64], consumer[:])
	value[104] = state
	binary.LittleEndian.PutUint32(value[100:104], end)
	return value
}

// The chain's head in these fakes is block 100 (0x64). Lease 7 is in no network: that is the ordinary case.
func TestConnectChecksTheLeaseAndGivesTheName(t *testing.T) {
	var account, other [32]byte
	account[0], other[0] = 1, 2
	chain := &groupChain{storage: map[string][]byte{
		blockchainbridge.LeaseStorageKey(7): leaseRecord(account, leaseStateActive, 500),
		blockchainbridge.LeaseStorageKey(8): leaseRecord(account, leaseStateActive, 90),
		blockchainbridge.LeaseStorageKey(9): leaseRecord(other, leaseStateActive, 500),
	}}
	server := httptest.NewServer(chain.handler(t))
	t.Cleanup(server.Close)
	dir, _ := databaseDirForTest(t)
	// A container given an address by hand before, and one that already holds the name.
	if err := recordConnectedLease(dir, 7, "172.18.0.2"); err != nil {
		t.Fatal(err)
	}
	connect := func(lease string) (string, error) {
		var out, errOut bytes.Buffer
		err := runConnect([]string{"--dir", dir, "--lease", lease, "--chain", server.URL, "--account", hex.EncodeToString(account[:])}, &out, &errOut)
		return out.String(), err
	}
	text, err := connect("7")
	if err != nil {
		t.Fatalf("a running lease in no network: %v", err)
	}
	if !strings.Contains(text, ".pgdb.openinfra.internal:5432/app") || strings.Contains(text, "hostaddr") {
		t.Fatalf("the string is not the name alone: %s", text)
	}
	if !strings.Contains(text, "moved: lease 7 ") {
		t.Fatalf("the container that holds an address is not listed: %s", text)
	}
	var confirmed bytes.Buffer
	if err := runConnect([]string{"--dir", dir, "--updated", "7"}, &confirmed, &confirmed); err != nil {
		t.Fatalf("confirm a string without an address: %v", err)
	}
	if text, err = connect("7"); err != nil || strings.Contains(text, "moved:") {
		t.Fatalf("an updated container is still listed: %v %s", err, text)
	}
	for lease, want := range map[string]string{"8": "is over", "9": "not this account's", "10": "not in finalized state"} {
		if _, err := connect(lease); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("lease %s: %v, want %q", lease, err, want)
		}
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
