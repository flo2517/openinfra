package tenantclient

// Cross-language vectors for the TypeScript SDK (ADR-062 Stage D). This
// test computes every vector with the Go encoders and compares the result
// with sdk/vectors/tenant-vectors.json, which the TypeScript tests read.
// A change on either side that moves a byte fails here or there.
//
// Regenerate after an intended change:
//
//	UPDATE_SDK_VECTORS=1 go test ./pkg/tenantclient/ -run SDKVectors

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/envelopesig"
)

type compactVector struct {
	Value uint64 `json:"value"`
	Hex   string `json:"hex"`
}

type requestCompletionVector struct {
	LeaseID uint64 `json:"lease_id"`
	Call    string `json:"call"`
}

type scheduleVector struct {
	Name             string   `json:"name"`
	SpecHash         string   `json:"spec_hash"`
	Profile          uint8    `json:"profile"`
	CPUMillicores    uint32   `json:"cpu_millicores"`
	RAMMB            uint64   `json:"ram_mb"`
	StorageGB        uint64   `json:"storage_gb"`
	Zone             string   `json:"zone"`
	MinReputationBps uint16   `json:"min_reputation_bps"`
	RequiresVM       bool     `json:"requires_vm"`
	DurationBlocks   uint32   `json:"duration_blocks"`
	Locators         []string `json:"locators"`
	Call             string   `json:"call"`
}

type envelopeVector struct {
	Seed      string `json:"seed"`
	Pubkey    string `json:"pubkey"`
	Genesis   string `json:"genesis"`
	LeaseID   uint64 `json:"lease_id"`
	Envelope  string `json:"envelope"`
	Digest    string `json:"digest"`
	Signature string `json:"signature"`
}

type specSaltVector struct {
	Seed       string `json:"seed"`
	Genesis    string `json:"genesis"`
	WorkloadID string `json:"workload_id"`
	Salt       string `json:"salt"`
}

type sdkVectors struct {
	Compact           []compactVector           `json:"compact"`
	RequestCompletion []requestCompletionVector `json:"request_completion"`
	ScheduleWorkload  []scheduleVector          `json:"schedule_workload"`
	Envelope          []envelopeVector          `json:"envelope"`
	SpecSalt          []specSaltVector          `json:"spec_salt"`
}

func sdkVectorsPath(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate this source file")
	}
	// control-plane/pkg/tenantclient -> repository root
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "sdk", "vectors", "tenant-vectors.json")
}

func buildSDKVectors(t *testing.T) sdkVectors {
	t.Helper()
	var out sdkVectors

	for _, value := range []uint64{0, 1, 63, 64, 16383, 16384, 1<<30 - 1, 1 << 30, 1 << 40} {
		out.Compact = append(out.Compact, compactVector{Value: value, Hex: hex.EncodeToString(blockchainbridge.CompactUint(value))})
	}

	for _, leaseID := range []uint64{1, 7, 1 << 40} {
		out.RequestCompletion = append(out.RequestCompletion, requestCompletionVector{
			LeaseID: leaseID,
			Call:    hex.EncodeToString(EncodeRequestCompletionCall(leaseID)),
		})
	}

	specHash := [32]byte{}
	for i := range specHash {
		specHash[i] = byte(i + 1)
	}
	schedules := []scheduleVector{
		{
			Name: "single-locator", SpecHash: hex.EncodeToString(specHash[:]), Profile: 1,
			CPUMillicores: 1500, RAMMB: 2048, StorageGB: 10, Zone: "eu-west-1",
			MinReputationBps: 5000, RequiresVM: false, DurationBlocks: 1000,
			Locators: []string{"http://127.0.0.1:8081"},
		},
		{
			Name: "two-locators-vm", SpecHash: hex.EncodeToString(specHash[:]), Profile: 2,
			CPUMillicores: 250, RAMMB: 128, StorageGB: 1, Zone: "",
			MinReputationBps: 0, RequiresVM: true, DurationBlocks: 5000,
			Locators: []string{"http://127.0.0.1:8081", "http://backup.example:8081"},
		},
	}
	for i := range schedules {
		s := &schedules[i]
		raw, _ := hex.DecodeString(s.SpecHash)
		var hash [32]byte
		copy(hash[:], raw)
		call, err := EncodeScheduleWorkloadCall(ScheduleParams{
			SpecHash: hash, Profile: s.Profile, CPUMillicores: s.CPUMillicores, RAMMB: s.RAMMB,
			StorageGB: s.StorageGB, Zone: s.Zone, MinReputationBps: s.MinReputationBps,
			RequiresVM: s.RequiresVM, DurationBlocks: s.DurationBlocks, DeliveryLocators: s.Locators,
		})
		if err != nil {
			t.Fatalf("%s: %v", s.Name, err)
		}
		s.Call = hex.EncodeToString(call)
	}
	out.ScheduleWorkload = schedules

	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	genesis := [32]byte{}
	for i := range genesis {
		genesis[i] = 0xAB
	}
	envelope := []byte("sealed-envelope-bytes-for-the-sdk-vector")
	const leaseID = 42
	key := ed25519.NewKeyFromSeed(seed)
	digest := envelopesig.Digest(genesis, leaseID, envelope)
	wire := envelopesig.Sign(key, genesis, leaseID, envelope)
	out.Envelope = []envelopeVector{{
		Seed:      hex.EncodeToString(seed),
		Pubkey:    hex.EncodeToString(key.Public().(ed25519.PublicKey)),
		Genesis:   hex.EncodeToString(genesis[:]),
		LeaseID:   leaseID,
		Envelope:  hex.EncodeToString(envelope),
		Digest:    hex.EncodeToString(digest[:]),
		Signature: hex.EncodeToString(wire),
	}}

	for _, id := range []string{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"} {
		salt, err := DeriveSpecSalt(seed, genesis, id)
		if err != nil {
			t.Fatalf("spec salt %s: %v", id, err)
		}
		out.SpecSalt = append(out.SpecSalt, specSaltVector{
			Seed:       hex.EncodeToString(seed),
			Genesis:    hex.EncodeToString(genesis[:]),
			WorkloadID: id,
			Salt:       hex.EncodeToString(salt),
		})
	}
	return out
}

func TestSDKVectors(t *testing.T) {
	want := buildSDKVectors(t)
	path := sdkVectorsPath(t)
	encoded, err := json.MarshalIndent(want, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	encoded = append(encoded, '\n')

	if os.Getenv("UPDATE_SDK_VECTORS") == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, encoded, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s", path)
		return
	}
	committed, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v (regenerate with UPDATE_SDK_VECTORS=1)", path, err)
	}
	if string(committed) != string(encoded) {
		t.Fatalf("%s is stale: the Go encoders changed. Regenerate with UPDATE_SDK_VECTORS=1 go test ./pkg/tenantclient/ -run SDKVectors, then update the TypeScript SDK to match", path)
	}
}
