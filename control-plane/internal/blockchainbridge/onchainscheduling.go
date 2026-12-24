package blockchainbridge

// Issue #281 (owner decision 2026-12-10): the OnChainSchedulingEnabled
// flag flip as a reproducible tool. This file is the bridge's encoding of
// pallet-scheduling's set_on_chain_scheduling; the operator command lives in
// cmd/controlplane-admin (set-on-chain-scheduling --enable|--disable) and
// make dev-up wires it in after the dev validators are registered.
//
// The mechanism, verified against the runtime rather than assumed:
//
//   - The flag gates ONLY schedule_workload (pallet-scheduling's
//     OnChainSchedulingDisabled guard). pallet-lease's create_lease -- the
//     Control Plane's off-chain lease path -- does not read it, so flipping
//     it never breaks the existing CP flow; it opens the tenant-signed
//     on-chain scheduling path (ADR-038 §8) that records ScheduledLeases
//     and lets confirm_deployed_by_provider land (issue #281's finding).
//
//   - set_on_chain_scheduling's origin is SchedulingModeOrigin, the
//     governance origin (ADR-049 §8): the flip is a pallet-governance proposal
//     the validators vote (governance.go). The sudo key cannot make it.
//
//   - The indices are pinned three ways: golden byte vectors below, the
//     committed runtime-metadata fixtures (testdata/metadata-v1{4,5,6}.bin,
//     parsed by onchainscheduling_test.go's walk), and source drift tests
//     against blockchain/pallets/scheduling/src/lib.rs +
//     blockchain/runtime/src/lib.rs. A renumbering fails a test, never a
//     live dispatch.

import (
	"context"
	"encoding/hex"
	"fmt"
)

const (
	// schedulingPalletIndex is pallet-scheduling's construct_runtime! index:
	// #[runtime::pallet_index(19)] pub type Scheduling =
	// pallet_scheduling::Pallet<Runtime> (blockchain/runtime/src/lib.rs).
	// Pinned against the runtime-metadata fixtures by
	// TestSchedulingCallIndicesMatchTheRuntimeMetadataFixtures.
	schedulingPalletIndex = 19

	// setOnChainSchedulingCallIndex is set_on_chain_scheduling's EXPLICIT
	// call index: #[pallet::call_index(3)]
	// (blockchain/pallets/scheduling/src/lib.rs).
	setOnChainSchedulingCallIndex = 3
)

// devChainSpecNames are the two dev chain specs' NAMES -- what system_chain
// returns (the spec's `name`; the id itself is not exposed over JSON-RPC).
// Mirrors fund-dev-providers.sh's dev_chain_names; keep in sync with
// blockchain/node/src/chain_spec.rs, the name<->id table ("OpenInfra
// Development" = openinfra-dev, "OpenInfra Local Testnet" =
// openinfra-local; both names are unique to their id there).
var devChainSpecNames = []string{"OpenInfra Development", "OpenInfra Local Testnet"}

// IsDevChainSpecName reports whether name is one of the two dev chain
// specs' names. The set-on-chain-scheduling tool refuses every other chain
// unless the operator passes --i-know-this-is-not-dev: on a real network
// the flag flip is governance's call (ADR-038 §8), never a tool's.
func IsDevChainSpecName(name string) bool {
	for _, dev := range devChainSpecNames {
		if name == dev {
			return true
		}
	}
	return false
}

// SystemChain returns the chain spec's name via system_chain -- the live
// chain-identity signal the dev-chain guard checks (the same method
// fund-dev-providers.sh curls). Hangs off RPCClient in this file rather
// than rpc.go: same-package methods in any file, the precedent
// networkvalidatorround.go's own RPCClient methods set.
func (c *RPCClient) SystemChain(ctx context.Context) (string, error) {
	var name string
	if err := c.call(ctx, "system_chain", []any{}, &name); err != nil {
		return "", err
	}
	return name, nil
}

// encodeSetOnChainSchedulingCall encodes
// pallet_scheduling::set_on_chain_scheduling(enabled): pallet index 19,
// call index 3, then the single `enabled: bool` argument -- bool's SCALE
// encoding is one byte (0x00 false / 0x01 true), the same shape
// encodeResolveDisputeCall's uphold argument uses.
func encodeSetOnChainSchedulingCall(enabled bool) []byte {
	call := []byte{schedulingPalletIndex, setOnChainSchedulingCallIndex}
	if enabled {
		call = append(call, 1)
	} else {
		call = append(call, 0)
	}
	return call
}

// onChainSchedulingEnabledStorageKey is
// pallet_scheduling::OnChainSchedulingEnabled -- a StorageValue with
// ValueQuery<bool>: the fixed 32-byte twox128(pallet) ++ twox128(item)
// prefix with NO map tail (the Timestamp::Now shape in storagekeys.go),
// and an ABSENT entry reads as false -- the genesis default, which is why
// a fresh chain has the flag OFF until it is flipped.
func onChainSchedulingEnabledStorageKey() string {
	key := append(twox128([]byte("Scheduling")), twox128([]byte("OnChainSchedulingEnabled"))...)
	return "0x" + hex.EncodeToString(key)
}

// OnChainSchedulingState is one finalized read of the flag: the decoded
// value, whether the storage entry is present at all (absent => the
// ValueQuery default false), and the finalized head the read came from
// (the evidence a caller reports).
type OnChainSchedulingState struct {
	Enabled bool
	Present bool
	Head    string
}

// ReadOnChainSchedulingEnabled reads the flag from FINALIZED storage
// (the head chain_getFinalizedHead names -- never the pending pool, never
// a best-chain read that could race the flip's own finality). A value
// that is not exactly one byte in {0x00, 0x01} is an error, not a
// silently-decoded false: a corrupted or re-shaped entry must surface.
func ReadOnChainSchedulingEnabled(ctx context.Context, rpc *RPCClient) (OnChainSchedulingState, error) {
	head, err := rpc.FinalizedHead(ctx)
	if err != nil {
		return OnChainSchedulingState{}, err
	}
	return readOnChainSchedulingEnabledAt(ctx, rpc, head)
}

func readOnChainSchedulingEnabledAt(ctx context.Context, rpc *RPCClient, head string) (OnChainSchedulingState, error) {
	value, found, err := rpc.Storage(ctx, onChainSchedulingEnabledStorageKey(), head)
	if err != nil {
		return OnChainSchedulingState{}, err
	}
	state := OnChainSchedulingState{Present: found, Head: head}
	if !found {
		return state, nil // ValueQuery: absent storage is false.
	}
	if len(value) != 1 {
		return OnChainSchedulingState{}, fmt.Errorf("OnChainSchedulingEnabled storage is %d bytes, want exactly 1 (a SCALE bool)", len(value))
	}
	if value[0] > 1 {
		return OnChainSchedulingState{}, fmt.Errorf("OnChainSchedulingEnabled storage is 0x%02x, not a SCALE bool (0x00 or 0x01)", value[0])
	}
	state.Enabled = value[0] == 1
	return state, nil
}

// EnsureOnChainScheduling returns only after the flag is in the requested
// state in FINALIZED storage and reports the verified read-back. alreadySet is
// true when the finalized state already matched the request: nothing was
// submitted (the idempotent no-op path make dev-up's reruns rely on).
//
// set_on_chain_scheduling is a governance act (ADR-049 §8): run carries the dev
// validators' keys that propose, vote and execute it. Its Call, What and Landed
// are set here. The caller bounds the whole operation through ctx.
func EnsureOnChainScheduling(ctx context.Context, rpc *RPCClient, enabled bool, run GovernanceRun) (bool, OnChainSchedulingState, error) {
	state, err := ReadOnChainSchedulingEnabled(ctx, rpc)
	if err != nil {
		return false, OnChainSchedulingState{}, err
	}
	if state.Enabled == enabled {
		return true, state, nil
	}
	run.Call = encodeSetOnChainSchedulingCall(enabled)
	run.What = fmt.Sprintf("Scheduling.set_on_chain_scheduling(%t)", enabled)
	run.Landed = func(ctx context.Context, head string) (bool, error) {
		read, err := readOnChainSchedulingEnabledAt(ctx, rpc, head)
		if err != nil {
			return false, err
		}
		state = read
		return read.Enabled == enabled, nil
	}
	if _, err := RunGovernanceCall(ctx, rpc, run); err != nil {
		return false, OnChainSchedulingState{}, err
	}
	return false, state, nil
}

// OnChainSchedulingEnabledStorageKey is the finalized storage key of the
// scheduling switch (pallet-scheduling's OnChainSchedulingEnabled), for tests
// that plant the flag.
func OnChainSchedulingEnabledStorageKey() string {
	return onChainSchedulingEnabledStorageKey()
}
