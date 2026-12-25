package main

import (
	"bytes"
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// The printed string names the tenant's local root file; the container's string names the mounted secret.
func TestPrintedStringKeepsTheLocalRootAndTheContainerNamesTheMount(t *testing.T) {
	dir, _ := databaseDirForTest(t)
	var out, errOut bytes.Buffer
	if err := runConnect([]string{"--dir", dir, "--address", "10.254.0.2"}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "sslrootcert="+url.QueryEscape(filepath.Join(dir, "root.pem"))) {
		t.Fatalf("the printed string does not name the local root: %s", out.String())
	}
	secrets, err := connectionSecrets(dir, "10.254.0.2")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range secrets {
		if s.Name == connectionSecretName && !strings.Contains(string(s.Value), "sslrootcert="+url.QueryEscape(containerRootPath)) {
			t.Fatalf("the container's string names a local path: %s", s.Value)
		}
	}
}

// After its secret is updated, a container is confirmed and no longer listed.
func TestConfirmedUpdateStopsTheListing(t *testing.T) {
	dir, _ := databaseDirForTest(t)
	var out, errOut bytes.Buffer
	if err := runConnect([]string{"--dir", dir, "--address", "10.254.0.5"}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if err := recordConnectedLease(dir, 7, "10.254.0.2"); err != nil {
		t.Fatal(err)
	}
	var first bytes.Buffer
	line := "postgresql://tenant@db.example.net:5432/app?channel_binding=disable&hostaddr=10.254.0.5&sslmode=verify-full"
	if err := reportMovedContainers(movedReport{dir: dir, current: "10.254.0.5", line: line, version: 1, notAfter: 2}, &first); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(first.String(), "lease 7") {
		t.Fatalf("the moved container is not listed: %s", first.String())
	}
	var confirm bytes.Buffer
	if err := confirmUpdate(dir, 7, &confirm); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "connection-7.txt")); !os.IsNotExist(err) {
		t.Fatalf("the update file is still there")
	}
	var second bytes.Buffer
	if err := reportMovedContainers(movedReport{dir: dir, current: "10.254.0.5", line: line, version: 1, notAfter: 2}, &second); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(second.String(), "lease 7") {
		t.Fatalf("a confirmed container is still listed: %s", second.String())
	}
}

// DP104: a lease still Created or Active is not over; completed, expired, disputed, gone or past its end are.
func TestLeaseOverRule(t *testing.T) {
	var account [32]byte
	account[0] = 1
	cases := map[uint64]struct {
		state byte
		over  bool
	}{
		1: {0, false}, // Created
		2: {1, false}, // Active
		3: {2, true},  // Completed
		4: {3, true},  // Expired
		5: {4, true},  // Disputed
	}
	storage := map[string][]byte{}
	for id, c := range cases {
		storage[blockchainbridge.LeaseStorageKey(id)] = leaseRecord(account, c.state, 500)
	}
	client := connectChain(t, storage)
	for id, c := range cases {
		got, err := leaseIsOver(context.Background(), client, id)
		if err != nil {
			t.Fatal(err)
		}
		if got != c.over {
			t.Fatalf("lease %d (state %d): over is %v, want %v", id, c.state, got, c.over)
		}
	}
	// Past its end, and gone, are over too.
	storage2 := map[string][]byte{blockchainbridge.LeaseStorageKey(9): leaseRecord(account, 1, 90)}
	client2 := connectChain(t, storage2)
	if over, _ := leaseIsOver(context.Background(), client2, 9); !over {
		t.Fatal("a lease past its end is not over")
	}
	if over, _ := leaseIsOver(context.Background(), client2, 10); !over {
		t.Fatal("a lease that is gone is not over")
	}
}

// An update records the address in the string waiting for that lease, not the last address connected here.
func TestConfirmedUpdateRecordsTheAddressOfItsOwnString(t *testing.T) {
	dir, _ := databaseDirForTest(t)
	var out, errOut bytes.Buffer
	if err := runConnect([]string{"--dir", dir, "--address", "10.254.0.5"}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if err := recordConnectedLease(dir, 7, "10.254.0.2"); err != nil {
		t.Fatal(err)
	}
	line := "postgresql://tenant@db.example.net:5432/app?channel_binding=disable&hostaddr=10.254.0.9&sslmode=verify-full"
	if err := os.WriteFile(filepath.Join(dir, "connection-7.txt"), []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var confirm bytes.Buffer
	if err := confirmUpdate(dir, 7, &confirm); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, connectedLeasesFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "7 10.254.0.9") {
		t.Fatalf("the lease records another address than its string: %s", data)
	}
}
