package attestlayout

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The Rust vector file is the shared case file: every STOPPED line's reason
// is known to this reader, and LEASE_COMPLETED is among them.
func TestTheSharedVectorsUseOnlyKnownStopReasons(t *testing.T) {
	data, err := os.ReadFile("../../../provider-agent/crates/agent-api/testdata/attestation-layout-2.txt")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var v map[string]any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatalf("vector line is not JSON: %v", err)
		}
		reason, ok := v["stop_reason"].(string)
		if !ok {
			continue
		}
		if !KnownStopReason(reason) {
			t.Fatalf("vector stop reason %q is not known to the reader", reason)
		}
		seen[reason] = true
	}
	if !seen["LEASE_COMPLETED"] {
		t.Fatal("the vector file must carry LEASE_COMPLETED")
	}
}

func TestAnUnknownStopReasonIsNotKnown(t *testing.T) {
	if KnownStopReason("TENANT_FORGED") || KnownStopReason("") {
		t.Fatal("an unknown reason must not be known")
	}
}
