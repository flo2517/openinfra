package scheduler

// ADR-038 §7's required scoring-parity contract test (issue #50).
//
// rank.go (this package) and pallet-scheduling's runtime scoring
// (blockchain/pallets/scheduling/src/lib.rs, score_candidate) are two
// implementations of ONE formula: the Control Plane's off-chain fallback
// path and the chain's authoritative path must never disagree about who
// wins a placement, or "the Control Plane's off-chain scheduler stays
// operable for one release behind a flag" (issue #50, ADR-012 §7) would
// quietly place workloads differently than the chain does. The constants
// (ProfileWeights, MaxReputation/DefaultReputation) are kept in step by
// hand; this test is the guard that makes drift a build failure instead
// of a production surprise.
//
// The mechanism is the same cross-tree golden-file idiom the spec-hash v2
// vectors use (blockchainbridge/testdata/spec-hash-v2.json): ONE committed
// JSON file, read by BOTH languages' test suites.
//
//   - this file's table (parityCases) is the single place the INPUTS are
//     authored; regeneration mode writes them, plus the outputs of THIS
//     side's implementation, into testdata/scoring-parity.json;
//   - comparison mode (the default, what CI runs) re-runs rank.go over the
//     COMMITTED inputs and requires the committed outputs;
//   - the Rust side (pallet-scheduling's tests.rs,
//     scoring_parity_cross_language_vectors) re-runs the runtime over the
//     same committed inputs and requires the same committed outputs,
//     independently.
//
// After an intentional scoring change, change BOTH implementations, then:
//
//	OPENINFRA_REGENERATE_SCORING_PARITY=1 go test ./internal/scheduler -run TestScoringParity
//
// review the diff, and commit it with the Rust-side change. CI never sets
// the variable.
//
// What is and is not comparable, stated rather than implied: the runtime
// ranks only on-chain facts (ADR-038 §1/§4), so the vectors carry exactly
// those -- availability CPU/RAM/storage, zone, VM capability, the five-
// dimension reputation vector, and the requirement/constraint shapes the
// runtime accepts. Bandwidth fit (and the WireGuard overhead adjustment) is
// deliberately off-chain (ADR-038 §4) and out of the vectors; the live
// Agent endpoint check is likewise not a consensus fact. Every candidate in
// the vectors therefore has an endpoint and no bandwidth requirement, which
// is rank.go's no-bandwidth path -- the one the runtime ports verbatim.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
)

const (
	parityVectorsPath = "testdata/scoring-parity.json"
	parityRegenerate  = "OPENINFRA_REGENERATE_SCORING_PARITY"

	// The runtime's MaxReputation / DefaultReputation parameter_types!
	// (blockchain/runtime/src/lib.rs), recorded IN the vectors file so the
	// Rust side asserts its fakes use the same pair.
	parityMaxReputation     = 1000
	parityDefaultReputation = 500
)

type parityRequirements struct {
	CPUMillicores uint32 `json:"cpu_millicores"`
	RAMMB         uint64 `json:"ram_mb"`
	StorageGB     uint64 `json:"storage_gb"`
	GPUCount      uint32 `json:"gpu_count,omitempty"`
}

type parityConstraints struct {
	RequiredZone     string `json:"required_zone"`
	MinReputationBps uint16 `json:"min_reputation_bps"`
	RequiresVM       bool   `json:"requires_vm"`
}

type parityCandidate struct {
	// ID is a small integer: it is the runtime account id on the Rust side
	// (SCALE-encoded little-endian, so byte order equals numeric order for
	// ids < 256) and the two-digit lowercase hex ProviderID on the Go side
	// (so string order equals numeric order) -- the one choice that makes
	// the two tie-break orders (rank.go: ProviderID string; runtime:
	// AccountId encoding) coincide on the vectors.
	ID                 uint8  `json:"id"`
	Zone               string `json:"zone"`
	VirtualizationCap  bool   `json:"virtualization_capable"`
	AvailCPUMillicores uint32 `json:"avail_cpu_millicores"`
	AvailRAMMB         uint64 `json:"avail_ram_mb"`
	AvailStorageGB     uint64 `json:"avail_storage_gb"`
	AvailGPUs          uint32 `json:"avail_gpus,omitempty"`
	// Reputation is [compute, storage, network, availability, reliability];
	// nil = no on-chain record (the DEFAULT-vector convention both sides
	// implement).
	Reputation *[5]uint32 `json:"reputation"`
}

type parityScore struct {
	ID       uint8  `json:"id"`
	TotalBps uint32 `json:"total_bps"`
}

type parityExpected struct {
	// Ranked is every eligible candidate, best first (descending score,
	// ties by ascending id).
	Ranked []parityScore `json:"ranked"`
	// Excluded is every candidate that is not eligible, ascending id.
	Excluded []int `json:"excluded"`
}

type parityCase struct {
	Name         string             `json:"name"`
	Profile      uint8              `json:"profile"`
	Requirements parityRequirements `json:"requirements"`
	Constraints  parityConstraints  `json:"constraints"`
	Candidates   []parityCandidate  `json:"candidates"`
	Expected     parityExpected     `json:"expected"`
}

type parityDocument struct {
	Description       string       `json:"description"`
	MaxReputation     uint32       `json:"max_reputation"`
	DefaultReputation uint32       `json:"default_reputation"`
	Cases             []parityCase `json:"cases"`
}

func rep(c, s, n, a, r uint32) *[5]uint32 { return &[5]uint32{c, s, n, a, r} }

// fits is a candidate with ample capacity for every case's requirements.
func fits(id uint8, reputation *[5]uint32) parityCandidate {
	return parityCandidate{ID: id, AvailCPUMillicores: 8000, AvailRAMMB: 16384, AvailStorageGB: 500, Reputation: reputation}
}

func withGPUs(candidate parityCandidate, free uint32) parityCandidate {
	candidate.AvailGPUs = free
	return candidate
}

// parityCases is the authored INPUT table (outputs are filled in by
// whichever implementation regenerates). At most 4 candidates per case --
// the Rust mock's MaxSchedulableProviders. Every CPU figure is a multiple
// of 250 millicores so the float32 core count rank.go receives on the wire
// is exact (the boundary conversion is not what this test is about).
func parityCases() []parityCase {
	nonUniform := rep(100, 300, 500, 700, 900)
	req := parityRequirements{CPUMillicores: 1000, RAMMB: 100, StorageGB: 10}
	none := parityConstraints{}

	cases := []parityCase{
		// The hand-computed anchor shared with the Rust unit test
		// schedule_selects_the_highest_scorer_and_commits_atomically
		// (COMPUTE: total = (10000*6000 + 9000*4000)/10000 = 9600).
		{Name: "compute-uniform-900-scores-9600", Profile: 1, Requirements: req, Constraints: none,
			Candidates: []parityCandidate{fits(1, rep(900, 900, 900, 900, 900))}},
		// One single-candidate case per profile row (the five-way weight
		// table, plus an unknown value that must land on the fallback row)
		// over a non-uniform vector, so a swapped weight changes the number.
		{Name: "profile-unspecified-fallback-row", Profile: 0, Requirements: req, Constraints: none,
			Candidates: []parityCandidate{fits(1, nonUniform)}},
		{Name: "profile-compute-intensive", Profile: 1, Requirements: req, Constraints: none,
			Candidates: []parityCandidate{fits(1, nonUniform)}},
		{Name: "profile-memory-intensive", Profile: 2, Requirements: req, Constraints: none,
			Candidates: []parityCandidate{fits(1, nonUniform)}},
		{Name: "profile-storage-intensive", Profile: 3, Requirements: req, Constraints: none,
			Candidates: []parityCandidate{fits(1, nonUniform)}},
		{Name: "profile-latency-sensitive", Profile: 4, Requirements: req, Constraints: none,
			Candidates: []parityCandidate{fits(1, nonUniform)}},
		{Name: "profile-unknown-value-uses-fallback-row", Profile: 99, Requirements: req, Constraints: none,
			Candidates: []parityCandidate{fits(1, nonUniform)}},
		// Integer truncation: the weighted fold and the final blend both
		// divide, so a vector that does not divide evenly pins the rounding
		// direction (down) on both sides.
		{Name: "truncating-division-memory-profile", Profile: 2, Requirements: req, Constraints: none,
			Candidates: []parityCandidate{fits(1, rep(333, 777, 111, 999, 555))}},
		// No on-chain record: scored with the DEFAULT vector (not zero).
		{Name: "no-reputation-record-scores-the-default-vector", Profile: 1, Requirements: req, Constraints: none,
			Candidates: []parityCandidate{fits(1, nil)}},
		// Ordering: highest score first; the weakest still ranked.
		{Name: "ranking-orders-by-score-descending", Profile: 1, Requirements: req, Constraints: none,
			Candidates: []parityCandidate{
				fits(1, rep(100, 100, 100, 100, 100)),
				fits(2, rep(900, 900, 900, 900, 900)),
				fits(3, rep(500, 500, 500, 500, 500)),
				fits(4, nil), // default vector == 500 each == same score as id 3
			}},
		// Ties break by ascending id on both sides.
		{Name: "equal-scores-break-ties-by-ascending-id", Profile: 3, Requirements: req, Constraints: none,
			Candidates: []parityCandidate{
				fits(4, rep(800, 800, 800, 800, 800)),
				fits(2, rep(800, 800, 800, 800, 800)),
				fits(3, rep(800, 800, 800, 800, 800)),
				fits(1, rep(800, 800, 800, 800, 800)),
			}},
		// Resource exclusions: each of the three on-chain resources, with
		// the exact-boundary candidate (available == required) INCLUDED.
		{Name: "insufficient-cpu-ram-storage-are-each-excluded", Profile: 1,
			Requirements: parityRequirements{CPUMillicores: 2000, RAMMB: 1024, StorageGB: 100}, Constraints: none,
			Candidates: []parityCandidate{
				{ID: 1, AvailCPUMillicores: 1750, AvailRAMMB: 4096, AvailStorageGB: 500, Reputation: rep(900, 900, 900, 900, 900)},
				{ID: 2, AvailCPUMillicores: 4000, AvailRAMMB: 1023, AvailStorageGB: 500, Reputation: rep(900, 900, 900, 900, 900)},
				{ID: 3, AvailCPUMillicores: 4000, AvailRAMMB: 4096, AvailStorageGB: 99, Reputation: rep(900, 900, 900, 900, 900)},
				{ID: 4, AvailCPUMillicores: 2000, AvailRAMMB: 1024, AvailStorageGB: 100, Reputation: rep(900, 900, 900, 900, 900)},
			}},
		// A zero requirement is satisfied by anything (including a provider
		// with nothing available) and never excludes.
		{Name: "zero-requirements-are-always-satisfied", Profile: 1,
			Requirements: parityRequirements{}, Constraints: none,
			Candidates: []parityCandidate{
				{ID: 1, Reputation: rep(900, 900, 900, 900, 900)},
				fits(2, rep(100, 100, 100, 100, 100)),
			}},
		// Zone: a hard exclusion; an UNDECLARED zone never satisfies a
		// required one (no neutral default, ADR-026 §4).
		{Name: "required-zone-excludes-undeclared-and-mismatched", Profile: 1, Requirements: req,
			Constraints: parityConstraints{RequiredZone: "eu-west"},
			Candidates: []parityCandidate{
				{ID: 1, Zone: "eu-west", AvailCPUMillicores: 8000, AvailRAMMB: 16384, AvailStorageGB: 500, Reputation: rep(400, 400, 400, 400, 400)},
				{ID: 2, Zone: "us-east", AvailCPUMillicores: 8000, AvailRAMMB: 16384, AvailStorageGB: 500, Reputation: rep(900, 900, 900, 900, 900)},
				{ID: 3, Zone: "", AvailCPUMillicores: 8000, AvailRAMMB: 16384, AvailStorageGB: 500, Reputation: rep(900, 900, 900, 900, 900)},
				{ID: 4, Zone: "eu-west", AvailCPUMillicores: 8000, AvailRAMMB: 16384, AvailStorageGB: 500, Reputation: rep(700, 700, 700, 700, 700)},
			}},
		// No zone constraint: zones are irrelevant to the score.
		{Name: "no-zone-constraint-ignores-declared-zones", Profile: 1, Requirements: req, Constraints: none,
			Candidates: []parityCandidate{
				{ID: 1, Zone: "eu-west", AvailCPUMillicores: 8000, AvailRAMMB: 16384, AvailStorageGB: 500, Reputation: rep(600, 600, 600, 600, 600)},
				{ID: 2, Zone: "", AvailCPUMillicores: 8000, AvailRAMMB: 16384, AvailStorageGB: 500, Reputation: rep(600, 600, 600, 600, 600)},
			}},
		// VM capability: a hard exclusion (absent == false == cannot).
		{Name: "requires-vm-excludes-incapable-providers", Profile: 1, Requirements: req,
			Constraints: parityConstraints{RequiresVM: true},
			Candidates: []parityCandidate{
				{ID: 1, VirtualizationCap: false, AvailCPUMillicores: 8000, AvailRAMMB: 16384, AvailStorageGB: 500, Reputation: rep(900, 900, 900, 900, 900)},
				{ID: 2, VirtualizationCap: true, AvailCPUMillicores: 8000, AvailRAMMB: 16384, AvailStorageGB: 500, Reputation: rep(300, 300, 300, 300, 300)},
			}},
		// Minimum-reputation floor: it is the UNWEIGHTED global average, on
		// a 0..10_000 bps scale. 5000 bps == average 500 of 1000: a provider
		// exactly AT the floor passes, one point below is excluded, and the
		// floor ignores the profile weights (id 3's COMPUTE-heavy vector
		// averages 500 even though its weighted score is high).
		{Name: "min-reputation-floor-is-the-unweighted-average", Profile: 1, Requirements: req,
			Constraints: parityConstraints{MinReputationBps: 5000},
			Candidates: []parityCandidate{
				fits(1, rep(500, 500, 500, 500, 500)), // average 500: AT the floor, passes
				fits(2, rep(500, 500, 500, 500, 495)), // average 499 (truncated): below, excluded
				fits(3, rep(1000, 1000, 500, 0, 0)),   // average 500, compute-heavy: passes
				fits(4, nil),                          // default vector == 500: passes at the floor
			}},
		// A floor of 0 is "no floor": even an all-zero vector is eligible.
		{Name: "zero-floor-admits-an-all-zero-vector", Profile: 1, Requirements: req,
			Constraints: parityConstraints{MinReputationBps: 0},
			Candidates:  []parityCandidate{fits(1, rep(0, 0, 0, 0, 0))}},
		// Nothing eligible at all: every candidate excluded, no winner.
		{Name: "no-eligible-candidate-yields-an-empty-ranking", Profile: 1,
			Requirements: parityRequirements{CPUMillicores: 64000, RAMMB: 1 << 20, StorageGB: 1 << 20}, Constraints: none,
			Candidates: []parityCandidate{fits(1, rep(900, 900, 900, 900, 900)), fits(2, nil)}},
		{Name: "gpu-request-excludes-providers-without-enough-gpus", Profile: 1,
			Requirements: parityRequirements{CPUMillicores: 1000, RAMMB: 100, StorageGB: 10, GPUCount: 2}, Constraints: none,
			Candidates: []parityCandidate{
				fits(1, rep(900, 900, 900, 900, 900)),
				withGPUs(fits(2, rep(800, 800, 800, 800, 800)), 1),
				withGPUs(fits(3, rep(100, 100, 100, 100, 100)), 2),
				withGPUs(fits(4, rep(500, 500, 500, 500, 500)), 4),
			}},
		{Name: "gpu-request-with-no-gpu-provider-yields-an-empty-ranking", Profile: 1,
			Requirements: parityRequirements{CPUMillicores: 1000, RAMMB: 100, StorageGB: 10, GPUCount: 1}, Constraints: none,
			Candidates: []parityCandidate{fits(1, nil), fits(2, nil)}},
	}
	return cases
}

// goParityDecision runs rank.go over one vector case and returns the
// outputs in the vectors' shape.
func goParityDecision(t *testing.T, c parityCase) parityExpected {
	t.Helper()
	if c.Constraints.MinReputationBps%10 != 0 {
		// rank.go's MinReputation is on the 0..MaxReputation scale; the
		// runtime's is in bps. The conversion is exact only for multiples
		// of 10_000/MaxReputation == 10 -- the contract of the orchestrator's
		// on-chain boundary conversion, and what these vectors stay inside.
		t.Fatalf("%s: min_reputation_bps %d is not a multiple of 10 (not exactly representable on rank.go's 0..%d scale)",
			c.Name, c.Constraints.MinReputationBps, parityMaxReputation)
	}
	candidates := make([]Candidate, 0, len(c.Candidates))
	for _, p := range c.Candidates {
		if p.AvailCPUMillicores%250 != 0 {
			t.Fatalf("%s: candidate %d cpu %d is not a multiple of 250 millicores (float32 core count would be inexact)", c.Name, p.ID, p.AvailCPUMillicores)
		}
		candidate := Candidate{
			ProviderID:            fmt.Sprintf("%02x", p.ID),
			AgentEndpoint:         "https://parity.invalid",
			CPUAvailableCores:     float32(p.AvailCPUMillicores) / 1000,
			RAMAvailableMB:        int64(p.AvailRAMMB),
			StorageAvailableGB:    int64(p.AvailStorageGB),
			FreeGPUs:              p.AvailGPUs,
			Zone:                  p.Zone,
			VirtualizationCapable: p.VirtualizationCap,
		}
		if p.Reputation != nil {
			candidate.HasReputation = true
			candidate.Reputation = ReputationVector{
				Compute: p.Reputation[0], Storage: p.Reputation[1], Network: p.Reputation[2],
				Availability: p.Reputation[3], Reliability: p.Reputation[4],
			}
		}
		candidates = append(candidates, candidate)
	}
	if c.Requirements.CPUMillicores%250 != 0 {
		t.Fatalf("%s: requirement cpu %d is not a multiple of 250 millicores", c.Name, c.Requirements.CPUMillicores)
	}
	requirements := &sharedv1.ResourceRequirements{
		Cpu:       float32(c.Requirements.CPUMillicores) / 1000,
		RamMb:     int64(c.Requirements.RAMMB),
		StorageGb: int64(c.Requirements.StorageGB),
		GpuCount:  int32(c.Requirements.GPUCount),
	}
	constraints := &sharedv1.WorkloadConstraints{
		RequiredZone:  c.Constraints.RequiredZone,
		MinReputation: float32(uint32(c.Constraints.MinReputationBps) * parityMaxReputation / 10_000),
		RequiresVm:    c.Constraints.RequiresVM,
	}

	decision := testRanker().Rank(sharedv1.WorkloadProfile(c.Profile), requirements, constraints, candidates)

	out := parityExpected{Ranked: []parityScore{}, Excluded: []int{}}
	for _, ranked := range decision.Ranked {
		var id uint8
		if _, err := fmt.Sscanf(ranked.ProviderID, "%02x", &id); err != nil {
			t.Fatalf("%s: unparseable provider id %q: %v", c.Name, ranked.ProviderID, err)
		}
		out.Ranked = append(out.Ranked, parityScore{ID: id, TotalBps: ranked.TotalBps})
	}
	for _, excluded := range decision.Excluded {
		var id uint8
		if _, err := fmt.Sscanf(excluded.ProviderID, "%02x", &id); err != nil {
			t.Fatalf("%s: unparseable provider id %q: %v", c.Name, excluded.ProviderID, err)
		}
		out.Excluded = append(out.Excluded, int(id))
	}
	// Ascending id, the order the vectors file (and the Rust side's set
	// comparison) commit to.
	for i := 1; i < len(out.Excluded); i++ {
		for j := i; j > 0 && out.Excluded[j-1] > out.Excluded[j]; j-- {
			out.Excluded[j-1], out.Excluded[j] = out.Excluded[j], out.Excluded[j-1]
		}
	}
	return out
}

func TestScoringParityWithTheRuntime(t *testing.T) {
	// The runtime pair rank.go is configured with in production is the
	// pair the vectors were authored under.
	if DefaultMaxReputationScore != parityMaxReputation || DefaultDefaultReputationScore != parityDefaultReputation {
		t.Fatalf("rank.go's default reputation pair (%d,%d) is not the vectors' pair (%d,%d)",
			DefaultMaxReputationScore, DefaultDefaultReputationScore, parityMaxReputation, parityDefaultReputation)
	}

	if os.Getenv(parityRegenerate) != "" {
		cases := parityCases()
		for i := range cases {
			cases[i].Expected = goParityDecision(t, cases[i])
		}
		document := parityDocument{
			Description:       "ADR-038 §7's scoring-parity golden vectors (issue #50): rank.go's ranking over the on-chain fact set must equal pallet-scheduling's runtime scoring on every row. INPUTS are authored in control-plane/internal/scheduler/parity_test.go (parityCases); GENERATED BY: OPENINFRA_REGENERATE_SCORING_PARITY=1 go test ./internal/scheduler -run TestScoringParity (rank.go's outputs); verified independently by blockchain/pallets/scheduling/src/tests.rs (scoring_parity_cross_language_vectors), which re-runs the runtime over the same inputs and requires the same outputs. Bandwidth fit and endpoint reachability are off-chain by design (ADR-038 §1/§4) and are not in the vectors. min_reputation_bps is a multiple of 10 so it converts exactly onto rank.go's 0..max_reputation scale. ids are < 256 so byte order == numeric order == two-digit-hex string order (the two tie-break orders coincide).",
			MaxReputation:     parityMaxReputation,
			DefaultReputation: parityDefaultReputation,
			Cases:             cases,
		}
		encoded, err := json.MarshalIndent(document, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(parityVectorsPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(parityVectorsPath, append(encoded, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}

	raw, err := os.ReadFile(parityVectorsPath)
	if err != nil {
		t.Fatalf("read the committed vectors file %s: %v -- it is a committed contract file; regenerate with %s=1 go test ./internal/scheduler -run TestScoringParity and commit the result", parityVectorsPath, err, parityRegenerate)
	}
	var document parityDocument
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatalf("parse %s: %v", parityVectorsPath, err)
	}
	if document.MaxReputation != parityMaxReputation || document.DefaultReputation != parityDefaultReputation {
		t.Fatalf("vectors file reputation pair (%d,%d) != (%d,%d)", document.MaxReputation, document.DefaultReputation, parityMaxReputation, parityDefaultReputation)
	}

	// The committed INPUTS must still be the authored table (a hand-edited
	// vectors file that no longer matches this file's cases is a drift the
	// Rust side would otherwise silently verify against stale inputs).
	authored := parityCases()
	if len(document.Cases) != len(authored) {
		t.Fatalf("vectors file has %d cases, parity_test.go authors %d -- regenerate", len(document.Cases), len(authored))
	}
	for i, want := range authored {
		got := document.Cases[i]
		got.Expected = parityExpected{}
		gotInputs, _ := json.Marshal(got)
		wantInputs, _ := json.Marshal(want)
		if string(gotInputs) != string(wantInputs) {
			t.Fatalf("case %q: committed inputs differ from the authored table -- regenerate\n got: %s\nwant: %s", want.Name, gotInputs, wantInputs)
		}
	}

	for _, c := range document.Cases {
		t.Run(c.Name, func(t *testing.T) {
			got := goParityDecision(t, c)
			gotJSON, _ := json.Marshal(got)
			wantJSON, _ := json.Marshal(c.Expected)
			if string(gotJSON) != string(wantJSON) {
				t.Fatalf("rank.go disagrees with the committed vectors\n got: %s\nwant: %s", gotJSON, wantJSON)
			}
		})
	}
}
