package tenantclient

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
)

type acceptanceCase struct {
	Name       string  `json:"name"`
	MemoryMB   string  `json:"memory_mb"`
	CPUCores   float64 `json:"cpu_cores"`
	EgressMbps int64   `json:"egress_mbps"`
	Runtime    int32   `json:"runtime"`
	Expect     string  `json:"expect"`
	Field      string  `json:"field"`
}

// The shared table is read by the Go, TypeScript and Python tests alike.
func TestSpecAcceptanceTableMatchesTheCheck(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "..", "sdk", "vectors", "spec-acceptance.json"))
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Cases []acceptanceCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	for _, c := range table.Cases {
		mem, err := strconv.ParseInt(c.MemoryMB, 10, 64)
		if err != nil {
			t.Fatalf("%s: memory_mb: %v", c.Name, err)
		}
		in := SpecInputs{WorkloadID: "w", Image: "i", CPUCores: float32(c.CPUCores), MemoryMB: mem, EgressMbps: int32(c.EgressMbps), Runtime: agentv1.Runtime(c.Runtime)}
		err = ValidateSpecLimits(in)
		switch c.Expect {
		case "accept":
			if err != nil {
				t.Fatalf("%s: refused: %v", c.Name, err)
			}
		case "refuse":
			if err == nil {
				t.Fatalf("%s: accepted", c.Name)
			}
			if !strings.Contains(err.Error(), c.Field) {
				t.Fatalf("%s: error does not name %s: %v", c.Name, c.Field, err)
			}
		default:
			t.Fatalf("%s: unknown expectation %q", c.Name, c.Expect)
		}
	}
}

func TestFunctionSpecMemoryIsNotCheckedHere(t *testing.T) {
	in := SpecInputs{WorkloadID: "w", Function: &FunctionInputs{}, MemoryMB: 0, Runtime: agentv1.Runtime_RUNTIME_CONTAINER}
	if err := ValidateSpecLimits(in); err != nil {
		t.Fatalf("function spec refused on memory: %v", err)
	}
}
