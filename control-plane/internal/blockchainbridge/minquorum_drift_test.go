// Copyright 2026 OpenInfra Network Contributors. SPDX-License-Identifier: Apache-2.0

package blockchainbridge

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// validatorMinQuorumPattern anchors to the AUTHORITATIVE runtime constant:
// `pub const ValidatorMinQuorum: u32 = N;` in blockchain/runtime/src/lib.rs
// (wired as pallet-network-validator's `type MinQuorum` -- the number of
// independent submissions close_round requires before it will aggregate a
// round). NetworkValidatorMinQuorum (committee.go) is a MIRROR consumed by
// the dashboard's ADR-047 §6 degraded-quorum report and the open-round
// quorum_reached flag; this drift guard (minproviderstake_drift_test.go's
// pattern, issue #231 slice 4) makes a stale mirror fail the build instead
// of silently reporting the wrong quorum state. The runtime's own constant
// remains authoritative; the mirror exists so the off-chain client can
// answer "is the quorum degraded" without a metadata parse.
var validatorMinQuorumPattern = regexp.MustCompile(`pub const ValidatorMinQuorum: u32 = ([0-9_]+);`)

func TestNetworkValidatorMinQuorumMirrorMatchesTheRuntimeSource(t *testing.T) {
	contents, err := os.ReadFile(runtimeLibPath(t))
	if err != nil {
		t.Fatalf("could not read blockchain/runtime/src/lib.rs: %v", err)
	}
	m := validatorMinQuorumPattern.FindSubmatch(contents)
	if m == nil {
		t.Fatal("could not find `pub const ValidatorMinQuorum: u32 = ...;` in blockchain/runtime/src/lib.rs -- the mirror's source moved; re-anchor this drift guard")
	}
	// Rust integer literals may carry `_` separators (1_000).
	digits := strings.ReplaceAll(string(m[1]), "_", "")
	runtimeQuorum, err := strconv.ParseUint(digits, 10, 32)
	if err != nil {
		t.Fatalf("could not parse ValidatorMinQuorum literal %q: %v", m[1], err)
	}
	if uint64(NetworkValidatorMinQuorum) != runtimeQuorum {
		t.Fatalf("blockchainbridge NetworkValidatorMinQuorum = %d but blockchain/runtime/src/lib.rs says %d -- the mirror must sync (drift guard, issue #231 slice 4; committee.go's comment names this contract)",
			NetworkValidatorMinQuorum, runtimeQuorum)
	}
}
