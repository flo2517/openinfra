// Copyright 2026 OpenInfra Network Contributors. SPDX-License-Identifier: Apache-2.0

// Issue #295 (owner directive): SupportedSpecVersion /
// SupportedTransactionVersion is the FIFTH location that must stay aligned
// with the runtime's VERSION block -- the four before it:
// blockchain/runtime/src/lib.rs, control-plane/internal/blockchainbridge/
// registrar.go, the networkvalidator fake chain (run_test.go), and
// agent-chain's EXPECTED_SPEC_VERSION / EXPECTED_TRANSACTION_VERSION. This
// drift detector mirrors the bridge's
// TestSupportedSpecVersionMatchesRuntime so the next version bump cannot
// forget the tenant client: without it, tenantctl would fail closed (named
// refusal, ErrVersionMismatch) against a renumbered runtime -- safe, but
// silently broken for every tenant flow until someone notices.
package tenantclient

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"testing"
)

var (
	tenantDriftVersionBlockPattern = regexp.MustCompile(`(?s)pub const VERSION: RuntimeVersion = RuntimeVersion \{.*?\};`)
	tenantDriftSpecPattern         = regexp.MustCompile(`spec_version:\s*(\d+)`)
	tenantDriftTxPattern           = regexp.MustCompile(`transaction_version:\s*(\d+)`)
)

// tenantRuntimeLibPath returns blockchain/runtime/src/lib.rs's path relative
// to this test file's own path via runtime.Caller -- control-plane and
// blockchain are sibling directories at the repo root.
func tenantRuntimeLibPath(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not determine this test file's own path via runtime.Caller")
	}
	return filepath.Join(filepath.Dir(thisFile), "..", "..", "..", "blockchain", "runtime", "src", "lib.rs")
}

// readTenantRuntimeVersionBlock reads the `pub const VERSION: RuntimeVersion`
// literal, anchored to the same block the bridge's drift tests use (the first
// one in the file -- fixtures and doc examples above it cannot match the
// anchored pattern).
func readTenantRuntimeVersionBlock(t *testing.T) []byte {
	t.Helper()
	contents, err := os.ReadFile(tenantRuntimeLibPath(t))
	if err != nil {
		t.Fatalf("could not read blockchain/runtime/src/lib.rs: %v", err)
	}
	block := tenantDriftVersionBlockPattern.Find(contents)
	if block == nil {
		t.Fatal("could not find the `pub const VERSION: RuntimeVersion` block in blockchain/runtime/src/lib.rs")
	}
	return block
}

func tenantVersionField(t *testing.T, block []byte, pattern *regexp.Regexp, field string) uint32 {
	t.Helper()
	m := pattern.FindSubmatch(block)
	if m == nil {
		t.Fatalf("no %s literal in the runtime VERSION block", field)
	}
	v, err := strconv.ParseUint(string(m[1]), 10, 32)
	if err != nil {
		t.Fatalf("could not parse %s %q: %v", field, m[1], err)
	}
	return uint32(v)
}

func TestTenantSupportedSpecVersionMatchesTheRuntimeSource(t *testing.T) {
	block := readTenantRuntimeVersionBlock(t)
	got := tenantVersionField(t, block, tenantDriftSpecPattern, "spec_version")
	if SupportedSpecVersion != got {
		t.Fatalf("tenantclient SupportedSpecVersion = %d but blockchain/runtime/src/lib.rs says %d -- "+
			"bump the constant in lockstep (fifth aligned location: runtime lib.rs, registrar.go, "+
			"networkvalidator fake chain, agent-chain EXPECTED_*, tenantclient)",
			SupportedSpecVersion, got)
	}
}

func TestTenantSupportedTransactionVersionMatchesTheRuntimeSource(t *testing.T) {
	block := readTenantRuntimeVersionBlock(t)
	got := tenantVersionField(t, block, tenantDriftTxPattern, "transaction_version")
	if SupportedTransactionVersion != got {
		t.Fatalf("tenantclient SupportedTransactionVersion = %d but blockchain/runtime/src/lib.rs says %d -- "+
			"bump the constant in lockstep (fifth aligned location: runtime lib.rs, registrar.go, "+
			"networkvalidator fake chain, agent-chain EXPECTED_*, tenantclient)",
			SupportedTransactionVersion, got)
	}
}
