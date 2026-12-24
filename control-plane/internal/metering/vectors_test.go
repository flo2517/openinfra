package metering

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"

	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
)

// The signed bytes of a metering statement, shared with the Rust Agent and the
// TypeScript and Python SDKs. Regenerate with
// OPENINFRA_REGENERATE_METERING_VECTORS=1 go test ./internal/metering/.
const vectorsPath = "../../../sdk/vectors/metering-statement.json"

type statementVector struct {
	Name                  string `json:"name"`
	GenesisHash           string `json:"genesis_hash"`
	WorkloadID            string `json:"workload_id"`
	LeaseID               string `json:"lease_id"`
	Sequence              uint64 `json:"sequence,string"`
	PeriodStart           uint64 `json:"period_start,string"`
	PeriodEnd             uint64 `json:"period_end,string"`
	MeteringSchemaVersion uint32 `json:"metering_schema_version"`
	CPUCoreSeconds        uint64 `json:"cpu_core_seconds,string"`
	RAMMBSeconds          uint64 `json:"ram_mb_seconds,string"`
	StorageGBSeconds      uint64 `json:"storage_gb_seconds,string"`
	NetworkEgressMB       uint64 `json:"network_egress_mb,string"`
	NetworkIngressMB      uint64 `json:"network_ingress_mb,string"`
	GPUSeconds            uint64 `json:"gpu_seconds,string"`
	FinalStatement        bool   `json:"final_statement"`
	SignedBytes           string `json:"signed_bytes"`
	Signature             string `json:"signature"`
}

type statementVectors struct {
	Description string            `json:"description"`
	Seed        string            `json:"test_only_seed"`
	PublicKey   string            `json:"public_key"`
	Statements  []statementVector `json:"statements"`
}

func (v statementVector) summary() *sharedv1.MeteringSummary {
	return &sharedv1.MeteringSummary{
		WorkloadId: v.WorkloadID, LeaseId: v.LeaseID, Sequence: v.Sequence,
		PeriodStart: v.PeriodStart, PeriodEnd: v.PeriodEnd, MeteringSchemaVersion: v.MeteringSchemaVersion,
		CpuCoreSeconds: v.CPUCoreSeconds, RamMbSeconds: v.RAMMBSeconds, StorageGbSeconds: v.StorageGBSeconds,
		NetworkEgressMb: v.NetworkEgressMB, NetworkIngressMb: v.NetworkIngressMB, GpuSeconds: v.GPUSeconds,
		FinalStatement: v.FinalStatement,
	}
}

func buildVectors(t *testing.T) statementVectors {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	key := ed25519.NewKeyFromSeed(seed)
	statement := statementVector{
		Name: "first statement", GenesisHash: strings.Repeat("45", 32), WorkloadID: "11111111-2222-3333-4444-555555555555", LeaseID: "42",
		Sequence: 1, PeriodStart: 1_700_000_000, PeriodEnd: 1_700_003_600, MeteringSchemaVersion: 1,
		CPUCoreSeconds: 3_600, RAMMBSeconds: 1_843_200, StorageGBSeconds: 7_200,
		NetworkEgressMB: 12, NetworkIngressMB: 30,
	}
	later := statement
	later.Name = "later statement, totals since the lease began"
	later.Sequence, later.PeriodStart, later.PeriodEnd = 7, 1_700_021_600, 1_700_025_200
	later.CPUCoreSeconds, later.RAMMBSeconds, later.StorageGBSeconds = 25_200, 12_902_400, 50_400
	later.NetworkEgressMB, later.NetworkIngressMB = 84, 210
	final := later
	final.Name = "final statement with the largest values"
	final.GenesisHash = strings.Repeat("00ff", 16)
	final.Sequence, final.FinalStatement = math.MaxUint64, true
	final.CPUCoreSeconds, final.RAMMBSeconds, final.StorageGBSeconds = math.MaxUint64, 1<<53+1, math.MaxUint64-1
	final.NetworkEgressMB, final.NetworkIngressMB, final.GPUSeconds = 1<<63, 1<<32, 5

	vectors := statementVectors{
		Description: "Signed bytes of an ADR-029 metering statement. The six counters are totals since the lease began. u64 values are decimal strings; bytes are hex.",
		Seed:        hex.EncodeToString(seed),
		PublicKey:   hex.EncodeToString(key.Public().(ed25519.PublicKey)),
	}
	for _, v := range []statementVector{statement, later, final} {
		genesis, err := hex.DecodeString(v.GenesisHash)
		if err != nil || len(genesis) != 32 {
			t.Fatalf("genesis hash %q", v.GenesisHash)
		}
		message := signedBytes([32]byte(genesis), v.summary())
		v.SignedBytes = hex.EncodeToString(message)
		v.Signature = hex.EncodeToString(ed25519.Sign(key, message))
		vectors.Statements = append(vectors.Statements, v)
	}
	return vectors
}

func TestMeteringStatementVectors(t *testing.T) {
	want, err := json.MarshalIndent(buildVectors(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if os.Getenv("OPENINFRA_REGENERATE_METERING_VECTORS") == "1" {
		if err := os.WriteFile(vectorsPath, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("%s is stale", vectorsPath)
	}
}
