package blockchainbridge

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// TestK9CaptureFixtures writes one Leases value and one finalized block from a
// running node as the second K9 fixture. It runs only when
// OPENINFRA_K9_CAPTURE_RPC names a node, so ordinary test runs skip it.
// Output goes to OPENINFRA_K9_CAPTURE_DIR (default: testdata/k9).
func TestK9CaptureFixtures(t *testing.T) {
	endpoint := os.Getenv("OPENINFRA_K9_CAPTURE_RPC")
	if endpoint == "" {
		t.Skip("OPENINFRA_K9_CAPTURE_RPC is not set")
	}
	client, err := NewRPCClient(endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	dir := os.Getenv("OPENINFRA_K9_CAPTURE_DIR")
	if dir == "" {
		dir = "testdata/k9"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	head, err := client.FinalizedHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	header, err := client.HeaderAt(ctx, head)
	if err != nil {
		t.Fatal(err)
	}
	number, err := header.BlockNumber()
	if err != nil {
		t.Fatal(err)
	}

	// The lease id is an input of the capture: a lease that exists on the node.
	leaseID := uint64(0)
	if raw := os.Getenv("OPENINFRA_K9_CAPTURE_LEASE"); raw != "" {
		n, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			t.Fatalf("OPENINFRA_K9_CAPTURE_LEASE: %v", err)
		}
		leaseID = n
	}
	value, found, err := client.Storage(ctx, leaseStorageKey(leaseID), head)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatalf("no Leases value for lease %d at finalized block %d", leaseID, number)
	}
	block, err := client.Block(ctx, head)
	if err != nil {
		t.Fatal(err)
	}

	leaseOut := map[string]any{
		"lease_id":   leaseID,
		"block":      number,
		"block_hash": head,
		"key":        leaseStorageKey(leaseID),
		"value":      "0x" + hex.EncodeToString(value),
	}
	blockOut, err := json.MarshalIndent(block, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	leaseBytes, err := json.MarshalIndent(leaseOut, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "leases-value.json"), append(leaseBytes, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "block.json"), append(blockOut, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
