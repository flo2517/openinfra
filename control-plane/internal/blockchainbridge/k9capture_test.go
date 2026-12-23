package blockchainbridge

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openinfra/network/internal/tenantcall"
)

// captureWindow bounds how far back the capture looks for a call: the node
// prunes state beyond its 256 finalized blocks, so a read further back cannot
// give the Leases value at that block.
const captureWindow = 256

// TestK9CaptureFixtures writes the second K9 fixture from a running node: the
// Leases value of a lease that a request_completion stopped, the block holding
// that call, and the block holding the schedule_workload call for the lease's
// resource hash. It runs only when OPENINFRA_K9_CAPTURE_RPC names a node. The
// hex of each is logged, so it can be copied out of the job log.
func TestK9CaptureFixtures(t *testing.T) {
	endpoint := os.Getenv("OPENINFRA_K9_CAPTURE_RPC")
	if endpoint == "" {
		t.Skip("OPENINFRA_K9_CAPTURE_RPC is not set")
	}
	client, err := NewRPCClient(endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	head, err := client.FinalizedHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	headHeader, err := client.HeaderAt(ctx, head)
	if err != nil {
		t.Fatal(err)
	}
	headNumber, err := headHeader.BlockNumber()
	if err != nil {
		t.Fatal(err)
	}

	type found struct {
		number uint64
		hash   string
		block  Block
	}
	// Walk back from the finalized head; the first request_completion wins.
	var completion *found
	var completionLease uint64
	for i := uint64(0); i < captureWindow && i <= headNumber; i++ {
		number := headNumber - i
		hash, ok, err := client.BlockHashAt(ctx, number)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			continue
		}
		block, err := client.Block(ctx, hash)
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range block.Extrinsics {
			ext, err := decodeHexString(raw)
			if err != nil {
				t.Fatal(err)
			}
			d, err := tenantcall.DecodeSignedExtrinsic(ext)
			if err != nil {
				continue // unsigned inherents are not the calls we look for
			}
			lease, ok, err := tenantcall.LeaseCompletion(d.Call)
			if err != nil {
				t.Fatal(err)
			}
			if ok {
				completion = &found{number: number, hash: hash, block: block}
				completionLease = lease
				break
			}
		}
		if completion != nil {
			break
		}
	}
	if completion == nil {
		t.Fatalf("no request_completion in the last %d finalized blocks", captureWindow)
	}

	leaseKey := leaseStorageKey(completionLease)
	value, ok, err := client.Storage(ctx, leaseKey, completion.hash)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("no Leases value for lease %d at block %d", completionLease, completion.number)
	}
	lease, err := tenantcall.DecodeLease(value)
	if err != nil {
		t.Fatal(err)
	}

	// The schedule call is found by its resource hash, searching back from the
	// completion block within the same window.
	var scheduled *found
	for i := uint64(0); i < captureWindow && i <= completion.number; i++ {
		number := completion.number - i
		hash, ok, err := client.BlockHashAt(ctx, number)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			continue
		}
		block, err := client.Block(ctx, hash)
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range block.Extrinsics {
			ext, err := decodeHexString(raw)
			if err != nil {
				t.Fatal(err)
			}
			d, err := tenantcall.DecodeSignedExtrinsic(ext)
			if err != nil {
				continue
			}
			h, ok, err := tenantcall.ScheduledResourceHash(d.Call)
			if err != nil {
				t.Fatal(err)
			}
			if ok && h == lease.ResourceHash {
				scheduled = &found{number: number, hash: hash, block: block}
				break
			}
		}
		if scheduled != nil {
			break
		}
	}
	if scheduled == nil {
		t.Fatalf("no schedule_workload for resource hash %x in the window", lease.ResourceHash)
	}

	dir := os.Getenv("OPENINFRA_K9_CAPTURE_DIR")
	if dir == "" {
		dir = "testdata/k9"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	leaseOut := map[string]any{
		"lease_id":         completionLease,
		"block":            completion.number,
		"block_hash":       completion.hash,
		"key":              leaseKey,
		"value":            "0x" + hex.EncodeToString(value),
		"provider":         hex.EncodeToString(lease.Provider[:]),
		"consumer":         hex.EncodeToString(lease.Consumer[:]),
		"resource_hash":    hex.EncodeToString(lease.ResourceHash[:]),
		"start":            lease.Start,
		"end":              lease.End,
		"state":            uint8(lease.State),
		"schedule_block":   scheduled.number,
		"completion_block": completion.number,
	}
	writeJSON(t, filepath.Join(dir, "leases-value.json"), leaseOut)
	writeJSON(t, filepath.Join(dir, "completion-block.json"), completion.block)
	writeJSON(t, filepath.Join(dir, "schedule-block.json"), scheduled.block)

	t.Logf("K9CAPTURE lease=%d completion_block=%d schedule_block=%d", completionLease, completion.number, scheduled.number)
	t.Logf("K9CAPTURE leases_value=0x%s", hex.EncodeToString(value))
	t.Logf("K9CAPTURE completion_block_hash=%s", completion.hash)
	t.Logf("K9CAPTURE schedule_block_hash=%s", scheduled.hash)
}

func decodeHexString(s string) ([]byte, error) {
	if len(s) >= 2 && s[:2] == "0x" {
		s = s[2:]
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("extrinsic hex: %w", err)
	}
	return b, nil
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
