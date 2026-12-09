// Copyright 2026 OpenInfra Network Contributors. SPDX-License-Identifier: Apache-2.0

package blockchainbridge

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// minProviderStakePattern anchors to the AUTHORITATIVE runtime constant:
// `pub const MinProviderStake: u64 = N;` in blockchain/runtime/src/lib.rs
// (wired as pallet-provider-registry's `type MinStake`, ADR-036 §1's bond
// gate on the Verified -> Active edge). registrar.go's `minProviderStake`
// is a MIRROR consumed by EnsureActive's pre-submission bond read; this
// drift guard (issue #122's discipline, extended to this constant per the
// owner's directive on PR #303, 2026-12-09) makes a stale mirror fail the
// build instead of shipping a conservative-but-wrong refusal number. The
// runtime's own gate remains authoritative; the mirror exists so the CP
// can fail loudly and immediately (ErrActivationBondRequired) instead of
// submitting an extrinsic the runtime can only reject.
var minProviderStakePattern = regexp.MustCompile(`pub const MinProviderStake: u64 = ([0-9_]+);`)

func TestMinProviderStakeMirrorMatchesTheRuntimeSource(t *testing.T) {
	contents, err := os.ReadFile(runtimeLibPath(t))
	if err != nil {
		t.Fatalf("could not read blockchain/runtime/src/lib.rs: %v", err)
	}
	m := minProviderStakePattern.FindSubmatch(contents)
	if m == nil {
		t.Fatal("could not find `pub const MinProviderStake: u64 = ...;` in blockchain/runtime/src/lib.rs -- the mirror's source moved; re-anchor this drift guard")
	}
	// Rust integer literals may carry `_` separators (1_000).
	digits := strings.ReplaceAll(string(m[1]), "_", "")
	runtimeStake, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		t.Fatalf("could not parse MinProviderStake literal %q: %v", m[1], err)
	}
	if minProviderStake != runtimeStake {
		t.Fatalf("blockchainbridge minProviderStake = %d but blockchain/runtime/src/lib.rs says %d -- the mirror must sync (drift guard, issue #122's discipline; registrar.go's comment names this contract)",
			minProviderStake, runtimeStake)
	}
}
