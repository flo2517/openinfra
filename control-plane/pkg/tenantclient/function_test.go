package tenantclient

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/specdomain"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"google.golang.org/protobuf/proto"
)

const goodDigest = "registry.example/fn:1@sha256:" +
	"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestValidateFunctionAcceptsTheStage1Limits(t *testing.T) {
	for _, f := range []FunctionInputs{
		{ImageDigest: goodDigest, MemoryMB: 1, MaxDurationMs: 0},
		{ImageDigest: goodDigest, MemoryMB: 512, MaxDurationMs: MaxFunctionDurationMs},
	} {
		if err := ValidateFunction(f); err != nil {
			t.Fatalf("%+v must be accepted: %v", f, err)
		}
	}
}

func TestValidateFunctionRefusesWhatTheAgentWouldRefuse(t *testing.T) {
	cases := map[string]FunctionInputs{
		"a tag, not a digest": {ImageDigest: "busybox:1.36", MemoryMB: 128},
		"an uppercase digest": {ImageDigest: strings.ToUpper(goodDigest), MemoryMB: 128},
		"a short digest":      {ImageDigest: goodDigest[:len(goodDigest)-1], MemoryMB: 128},
		"zero memory":         {ImageDigest: goodDigest, MemoryMB: 0},
		"memory above 512":    {ImageDigest: goodDigest, MemoryMB: 513},
		"duration above 300s": {ImageDigest: goodDigest, MemoryMB: 128, MaxDurationMs: MaxFunctionDurationMs + 1},
	}
	for name, f := range cases {
		if err := ValidateFunction(f); !errors.Is(err, ErrInvalidFunction) {
			t.Errorf("%s must be refused with ErrInvalidFunction, got %v", name, err)
		}
	}
}

func TestFunctionSpecCarriesTheBlockUnderV3(t *testing.T) {
	salt := bytes.Repeat([]byte{0xa5}, SaltLen)
	spec, err := BuildSpecBytes(SpecInputs{
		WorkloadID: "67e55044-10b1-426f-9247-bb680e5fe0c8",
		Function:   &FunctionInputs{ImageDigest: goodDigest, MemoryMB: 128, MaxDurationMs: 5000},
	}, salt)
	if err != nil {
		t.Fatal(err)
	}
	var request agentv1.DeployRequest
	if err := proto.Unmarshal(spec[SaltLen:], &request); err != nil {
		t.Fatal(err)
	}
	fn := request.GetFunction()
	if fn == nil || fn.GetImageDigest() != goodDigest || fn.GetMemoryMb() != 128 || fn.GetMaxDurationMs() != 5000 {
		t.Fatalf("the function block did not round-trip: %v", fn)
	}
	if request.GetImage() != "" {
		t.Fatal("a function spec carries no workload image")
	}
	fields, err := specdomain.TopLevelFields(spec[SaltLen:])
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fields {
		found = found || f == 18
	}
	if !found {
		t.Fatalf("field 18 must be a top-level field of the sealed spec, got %v", fields)
	}
	got, err := SpecHash(spec)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := specdomain.Commitment(spec)
	if got != want {
		t.Fatal("SpecHash must be the one commitment function")
	}
}

func TestFunctionSpecRefusesAnImageAndSecrets(t *testing.T) {
	salt := bytes.Repeat([]byte{0xa5}, SaltLen)
	fn := &FunctionInputs{ImageDigest: goodDigest, MemoryMB: 128}
	if _, err := BuildSpecBytes(SpecInputs{WorkloadID: "67e55044-10b1-426f-9247-bb680e5fe0c8", Image: "busybox", Function: fn}, salt); err == nil {
		t.Fatal("a function spec with a workload image must be refused")
	}
	if _, err := BuildSpecBytes(SpecInputs{WorkloadID: "67e55044-10b1-426f-9247-bb680e5fe0c8", Function: fn, Secrets: nil}, salt); err != nil {
		t.Fatalf("a function spec without secrets is accepted: %v", err)
	}
}

// TestTheBuilderMatchesTheSharedFunctionVector pins the tenant builder's bytes for a
// function spec to the shared vector the Rust Agent also reads.
func TestTheBuilderMatchesTheSharedFunctionVector(t *testing.T) {
	raw, err := os.ReadFile("../../../provider-agent/crates/agent-chain/testdata/spec-commitment-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []struct {
			Name    string `json:"name"`
			SpecHex string `json:"spec_hex"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var want string
	for _, c := range doc.Cases {
		if strings.HasPrefix(c.Name, "v3: the tenant builder's function block") {
			want = c.SpecHex
		}
	}
	if want == "" {
		t.Fatal("the shared vectors carry no function-block case")
	}
	spec, err := BuildSpecBytes(SpecInputs{
		WorkloadID: "67e55044-10b1-426f-9247-bb680e5fe0c8",
		Function:   &FunctionInputs{ImageDigest: goodDigest, MemoryMB: 128, MaxDurationMs: 5000},
	}, bytes.Repeat([]byte{0xa5}, SaltLen))
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(spec) != want {
		t.Fatalf("the builder drifted from the shared vector:\n got %x\nwant %s", spec, want)
	}
}
