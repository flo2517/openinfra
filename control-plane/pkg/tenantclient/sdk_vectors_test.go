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
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/envelopesig"
	"github.com/openinfra/network/internal/tenantsecrets"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"golang.org/x/crypto/blake2b"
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
	GPUCount         uint8    `json:"gpu_count,omitempty"`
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

// meshTagVector pins DeriveMeshNetworkTag: the name is hashed as its UTF-8
// bytes, as given (no normalisation).
type meshTagVector struct {
	Seed string `json:"seed"`
	Name string `json:"name"`
	Tag  string `json:"tag"`
}

type blake2bVector struct {
	Input  string `json:"input"`
	Digest string `json:"digest"`
}

// extrinsicVector pins the signing payload, the signature and the signed
// extrinsic that tenantclient builds (the mortal era, ADR-046 §1).
type extrinsicVector struct {
	Name         string `json:"name"`
	Seed         string `json:"seed"`
	Account      string `json:"account"`
	Genesis      string `json:"genesis"`
	Call         string `json:"call"`
	Nonce        uint64 `json:"nonce"`
	SpecVersion  uint32 `json:"spec_version"`
	TxVersion    uint32 `json:"transaction_version"`
	AnchorNumber uint64 `json:"anchor_number"`
	AnchorHash   string `json:"anchor_hash"`
	SigningInput string `json:"signing_payload"`
	Signature    string `json:"signature"`
	Extrinsic    string `json:"extrinsic"`
}

type specSecretVector struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// specPayloadVector pins BuildSpecBytes's payload (the proto3 DeployRequest
// after the 32-byte salt), byte for byte, for the TypeScript and Python encoders.
type specPayloadVector struct {
	Name       string             `json:"name"`
	WorkloadID string             `json:"workload_id"`
	Image      string             `json:"image"`
	CPUCores   float32            `json:"cpu_cores"`
	MemoryMB   int64              `json:"memory_mb"`
	EgressMbps int32              `json:"egress_mbps"`
	Runtime    int32              `json:"runtime"`
	Secrets    []specSecretVector `json:"secrets"`
	Payload    string             `json:"payload"`
}

type sdkVectors struct {
	Blake2b256        []blake2bVector           `json:"blake2b_256"`
	Extrinsic         []extrinsicVector         `json:"extrinsic"`
	SpecPayload       []specPayloadVector       `json:"spec_payload"`
	Compact           []compactVector           `json:"compact"`
	RequestCompletion []requestCompletionVector `json:"request_completion"`
	ScheduleWorkload  []scheduleVector          `json:"schedule_workload"`
	Envelope          []envelopeVector          `json:"envelope"`
	SpecSalt          []specSaltVector          `json:"spec_salt"`
	MeshNetworkTag    []meshTagVector           `json:"mesh_network_tag"`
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
			CPUMillicores: 1500, RAMMB: 2048, StorageGB: 10, GPUCount: 2, Zone: "eu-west-1",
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
			StorageGB: s.StorageGB, GPUCount: s.GPUCount, Zone: s.Zone, MinReputationBps: s.MinReputationBps,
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

	// Block boundaries (BLAKE2b's block is 128 bytes; the last block is
	// compressed with the final flag, so 127/128/129 and 256/257 differ in
	// which block carries it), plus multi-block inputs. Byte patterns are
	// i%251 so the vectors are reproducible from a one-line script.
	blake2bInputs := [][]byte{[]byte(""), []byte("abc"), []byte(strings.Repeat("a", 300))}
	for _, n := range []int{127, 128, 129, 256, 257, 1000} {
		input := make([]byte, n)
		for i := range input {
			input[i] = byte(i % 251)
		}
		blake2bInputs = append(blake2bInputs, input)
	}
	for _, input := range blake2bInputs {
		digest := blake2b.Sum256(input)
		out.Blake2b256 = append(out.Blake2b256, blake2bVector{Input: hex.EncodeToString(input), Digest: hex.EncodeToString(digest[:])})
	}

	extrinsicSeed := make([]byte, ed25519.SeedSize)
	for i := range extrinsicSeed {
		extrinsicSeed[i] = byte(0x40 + i)
	}
	extrinsicKey := ed25519.NewKeyFromSeed(extrinsicSeed)
	var account [32]byte
	copy(account[:], extrinsicKey.Public().(ed25519.PublicKey))
	var extGenesis [32]byte
	for i := range extGenesis {
		extGenesis[i] = 0xAB
	}
	extCases := []struct {
		name       string
		call       []byte
		nonce      uint64
		version    blockchainbridge.RuntimeVersion
		anchorNum  uint64
		anchorHash byte
	}{
		{"request-completion-short", EncodeRequestCompletionCall(7), 3,
			blockchainbridge.RuntimeVersion{SpecVersion: 1, TransactionVersion: 1}, 1000, 0x22},
		{"schedule-workload-hashed", mustScheduleCall(t, schedules[0]), 5,
			blockchainbridge.RuntimeVersion{SpecVersion: 2, TransactionVersion: 4}, 1 << 20, 0x33},
	}
	for _, c := range extCases {
		var anchorHash [32]byte
		for i := range anchorHash {
			anchorHash[i] = c.anchorHash
		}
		anchor := blockchainbridge.EraAnchor{Number: c.anchorNum, Hash: anchorHash}
		signingInput := (&Client{}).SigningPayload(c.call, c.nonce, c.version, extGenesis, anchor)
		signature := ed25519.Sign(extrinsicKey, signingInput)
		extrinsic := BuildSignedExtrinsic(account, c.call, c.nonce, signature, anchor)
		out.Extrinsic = append(out.Extrinsic, extrinsicVector{
			Name:         c.name,
			Seed:         hex.EncodeToString(extrinsicSeed),
			Account:      hex.EncodeToString(account[:]),
			Genesis:      hex.EncodeToString(extGenesis[:]),
			Call:         hex.EncodeToString(c.call),
			Nonce:        c.nonce,
			SpecVersion:  c.version.SpecVersion,
			TxVersion:    c.version.TransactionVersion,
			AnchorNumber: c.anchorNum,
			AnchorHash:   hex.EncodeToString(anchorHash[:]),
			SigningInput: hex.EncodeToString(signingInput),
			Signature:    hex.EncodeToString(signature),
			Extrinsic:    hex.EncodeToString(extrinsic),
		})
	}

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

	otherSeed := make([]byte, ed25519.SeedSize)
	for i := range otherSeed {
		otherSeed[i] = 0x42
	}
	for _, c := range []struct {
		seed []byte
		name string
	}{{seed, "prod"}, {seed, "r\u00e9seau priv\u00e9"}, {otherSeed, "prod"}} {
		tag, err := DeriveMeshNetworkTag(c.seed, c.name)
		if err != nil {
			t.Fatalf("mesh network tag %q: %v", c.name, err)
		}
		out.MeshNetworkTag = append(out.MeshNetworkTag, meshTagVector{
			Seed: hex.EncodeToString(c.seed), Name: c.name, Tag: hex.EncodeToString(tag[:]),
		})
	}

	longImage := "registry.example/" + strings.Repeat("a", 200) + ":1.0"
	payloadCases := []specPayloadVector{
		{Name: "defaults-only", WorkloadID: "11111111-1111-4111-8111-111111111111",
			Image: "docker.io/library/nginx:1.27"},
		{Name: "fractional-cpu-and-secrets", WorkloadID: "22222222-2222-4222-8222-222222222222",
			Image: "docker.io/library/nginx:1.27", CPUCores: 1.5, MemoryMB: 2048, EgressMbps: 100,
			Runtime: int32(agentv1.Runtime_RUNTIME_CONTAINER),
			Secrets: []specSecretVector{{Name: "api-token", Value: "s3cr3t"}, {Name: "db.pass", Value: "hunter2"}}},
		{Name: "long-image-big-memory", WorkloadID: "33333333-3333-4333-8333-333333333333",
			Image: longImage, CPUCores: 0.25, MemoryMB: 1 << 40, Runtime: int32(agentv1.Runtime_RUNTIME_CONTAINER)},
	}
	for i := range payloadCases {
		c := &payloadCases[i]
		secrets := make([]tenantsecrets.Secret, 0, len(c.Secrets))
		for _, sec := range c.Secrets {
			secrets = append(secrets, tenantsecrets.Secret{Name: sec.Name, Value: []byte(sec.Value)})
		}
		spec, err := BuildSpecBytes(SpecInputs{
			WorkloadID: c.WorkloadID, Image: c.Image, CPUCores: c.CPUCores, MemoryMB: c.MemoryMB,
			EgressMbps: c.EgressMbps, Runtime: agentv1.Runtime(c.Runtime), Secrets: secrets,
		}, make([]byte, SaltLen))
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		c.Payload = hex.EncodeToString(spec[SaltLen:])
	}
	out.SpecPayload = payloadCases
	return out
}

// mustScheduleCall encodes one schedule vector's call.
func mustScheduleCall(t *testing.T, s scheduleVector) []byte {
	t.Helper()
	raw, _ := hex.DecodeString(s.SpecHash)
	var hash [32]byte
	copy(hash[:], raw)
	call, err := EncodeScheduleWorkloadCall(ScheduleParams{
		SpecHash: hash, Profile: s.Profile, CPUMillicores: s.CPUMillicores, RAMMB: s.RAMMB,
		StorageGB: s.StorageGB, GPUCount: s.GPUCount, Zone: s.Zone, MinReputationBps: s.MinReputationBps,
		RequiresVM: s.RequiresVM, DurationBlocks: s.DurationBlocks, DeliveryLocators: s.Locators,
	})
	if err != nil {
		t.Fatal(err)
	}
	return call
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
