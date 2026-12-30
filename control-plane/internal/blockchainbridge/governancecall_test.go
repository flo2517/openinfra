package blockchainbridge

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

const (
	callTestBest     = 200
	callTestAnchor   = callTestBest - recoveryAnchorDepth
	callTestIncluded = callTestBest + 1
)

// callRecord is Governance.Proposals[id] for a proposal of call still being
// voted on.
func callRecord(call []byte) string {
	record := append(make([]byte, 32), compactUint(uint64(len(call)))...)
	record = append(record, call...)
	record = append(record, make([]byte, 32+4)...) // call hash, created at
	record = append(record, 0, 0)                  // voting, no votes
	return "0x" + hex.EncodeToString(record)
}

func callTestContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	t.Cleanup(cancel)
	return ctx
}

// The chain consumes the proposal and accepts the extrinsic even when the
// proposed call failed, so only what it then stores tells the two apart.
func TestAnExecutionWithoutItsEffectIsAnError(t *testing.T) {
	provider := [32]byte{7}
	on := encodeSetOnChainSchedulingCall(true)
	verify := EncodeVerifyProviderCall(provider)
	flagKey, providerKey := onChainSchedulingEnabledStorageKey(), providerStorageKey(provider)
	for name, tc := range map[string]struct {
		call       []byte
		key, value string
		done       bool
	}{
		"flag on":              {on, flagKey, "0x01", true},
		"flag still off":       {on, flagKey, "0x00", false},
		"flag absent":          {on, "", "", false},
		"provider verified":    {verify, providerKey, "0x" + hex.EncodeToString(providerValue(provider, provider, ProviderStatusVerified)), true},
		"provider then active": {verify, providerKey, "0x" + hex.EncodeToString(providerValue(provider, provider, ProviderStatusActive)), true},
		"provider unchanged":   {verify, providerKey, "0x" + hex.EncodeToString(providerValue(provider, provider, ProviderStatusRegistered)), false},
		"provider absent":      {verify, "", "", false},
	} {
		node := &stalledNode{finalized: 10, best: callTestBest, values: map[storedAt]string{
			{governanceProposalStorageKey(3), blockHashHex(callTestAnchor)}: callRecord(tc.call),
			{tc.key, blockHashHex(callTestIncluded)}:                        tc.value,
		}}
		_, err := stalledRegistrar(t, node).ExecuteGovernanceProposal(callTestContext(t), 3, tc.call, true)
		if tc.done && err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if !tc.done && !errors.Is(err, errEffectMissing) {
			t.Errorf("%s: got %v, want errEffectMissing", name, err)
		}
	}
}

// The member approved the call they were shown, not a number.
func TestNothingIsSignedForAnotherCallThanTheOneShown(t *testing.T) {
	shown := encodeSetOnChainSchedulingCall(true)
	for name, record := range map[string]string{
		"another call": callRecord(encodeSetOnChainSchedulingCall(false)),
		"no proposal":  "",
	} {
		node := &stalledNode{finalized: 10, best: callTestBest, values: map[storedAt]string{}}
		if record != "" {
			node.values[storedAt{governanceProposalStorageKey(3), blockHashHex(callTestAnchor)}] = record
		}
		registrar := stalledRegistrar(t, node)
		if _, _, err := registrar.VoteGovernanceProposal(callTestContext(t), 3, shown, true, true); err == nil {
			t.Errorf("voted with %s in the block signed from", name)
		}
		if _, err := registrar.ExecuteGovernanceProposal(callTestContext(t), 3, shown, true); err == nil {
			t.Errorf("executed with %s in the block signed from", name)
		}
		if len(node.extrinsics) != 0 {
			t.Errorf("with %s, %d calls were signed and sent", name, len(node.extrinsics))
		}
	}
}

func TestARegistrarSignsOnlyForTheExpectedGenesis(t *testing.T) {
	shown := encodeSetOnChainSchedulingCall(true)
	node := &stalledNode{finalized: 10, best: callTestBest, values: map[storedAt]string{
		{governanceProposalStorageKey(3), blockHashHex(callTestAnchor)}:   callRecord(shown),
		{governanceProposalStorageKey(3), blockHashHex(callTestIncluded)}: callRecord(shown),
	}}
	registrar := stalledRegistrar(t, node)
	registrar.ExpectGenesis([32]byte{0xff})
	if _, _, err := registrar.VoteGovernanceProposal(callTestContext(t), 3, shown, true, true); !errors.Is(err, ErrOtherChain) || len(node.extrinsics) != 0 {
		t.Fatalf("on another chain: %v, %d calls sent", err, len(node.extrinsics))
	}
	genesis, err := fixedHash(blockHashHex(0))
	if err != nil {
		t.Fatal(err)
	}
	registrar.ExpectGenesis(genesis)
	if _, _, err := registrar.VoteGovernanceProposal(callTestContext(t), 3, shown, true, true); err != nil {
		t.Fatalf("on the expected chain: %v", err)
	}
}

func TestEveryStatusChangeIsNamed(t *testing.T) {
	for status, word := range map[byte]string{ProviderStatusVerified: "verify", ProviderStatusActive: "reinstate", ProviderStatusSuspended: "SUSPEND", ProviderStatusRemoved: "REMOVE"} {
		effect, err := DescribeGovernanceCall(statusCall([32]byte{7}, status))
		if err != nil || !strings.Contains(effect, word) {
			t.Errorf("status %d: %q, %v", status, effect, err)
		}
	}
	for _, status := range []byte{ProviderStatusRegistered, 5} {
		if effect, err := DescribeGovernanceCall(statusCall([32]byte{7}, status)); err == nil {
			t.Errorf("status %d, which no proposal can set, was described: %q", status, effect)
		}
	}
	for from := byte(0); from <= 5; from++ {
		if StatusChangeIsValid(from, ProviderStatusVerified) != (from == ProviderStatusRegistered) {
			t.Errorf("Verified from %s", ProviderStatusName(from))
		}
		if StatusChangeIsValid(from, ProviderStatusRemoved) != (from < ProviderStatusRemoved) {
			t.Errorf("Removed from %s", ProviderStatusName(from))
		}
	}
	if StatusChangeIsValid(ProviderStatusVerified, ProviderStatusActive) {
		t.Error("only the provider itself goes from Verified to Active")
	}
}
