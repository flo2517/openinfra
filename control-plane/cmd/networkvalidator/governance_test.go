package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
)

const testGenesisHex = "0x" + "11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff"

func TestGovernanceRequiresAnExpectedGenesis(t *testing.T) {
	if _, _, err := parseGovernanceFlags([]string{"show", "1"}); err == nil || !strings.Contains(err.Error(), "--expect-genesis") {
		t.Fatalf("parseGovernanceFlags without --expect-genesis: err = %v, want the genesis requirement", err)
	}
	if _, _, err := parseGovernanceFlags([]string{"show", "1", "--expect-genesis", "0x1234"}); err == nil {
		t.Fatal("a genesis of the wrong length was accepted")
	}
	if _, _, err := parseGovernanceFlags([]string{"show", "1", "--expect-genesis"}); err == nil {
		t.Fatal("--expect-genesis without a value was accepted")
	}
}

func TestGovernanceFlagsAreRemovedFromTheCommand(t *testing.T) {
	opts, rest, err := parseGovernanceFlags([]string{"vote", "--dry-run", "7", "approve", "--expect-genesis", testGenesisHex})
	if err != nil {
		t.Fatalf("parseGovernanceFlags: %v", err)
	}
	if !opts.dryRun || opts.again {
		t.Fatalf("options = %+v, want dry-run only", opts)
	}
	if strings.Join(rest, " ") != "vote 7 approve" {
		t.Fatalf("rest = %q, want the subcommand and its arguments only", rest)
	}
}

func TestCheckGenesisRefusesAnotherChain(t *testing.T) {
	want, err := parseGenesisHex(testGenesisHex)
	if err != nil {
		t.Fatalf("parseGenesisHex: %v", err)
	}
	if err := checkGenesis(want, want); err != nil {
		t.Fatalf("checkGenesis on the expected chain: %v", err)
	}
	var other [32]byte
	other[0] = 1
	if err := checkGenesis(other, want); err == nil || !strings.Contains(err.Error(), "nothing was signed") {
		t.Fatalf("checkGenesis on another chain: err = %v, want a refusal that signs nothing", err)
	}
}

func TestCheckExecutableWindow(t *testing.T) {
	p := blockchainbridge.FinalizedProposal{Found: true, Number: 100, Proposal: blockchainbridge.GovernanceProposal{Approved: true, ExecutableAt: 100, ExpiresAt: 200}}
	if err := checkExecutable(p); err != nil {
		t.Fatalf("inside the window: %v", err)
	}
	p.Number = 99
	if err := checkExecutable(p); err == nil {
		t.Fatal("executed before ExecutableAt")
	}
	p.Number = 200
	if err := checkExecutable(p); err == nil {
		t.Fatal("executed at ExpiresAt")
	}
	p.Number = 150
	p.Proposal.Approved = false
	if err := checkExecutable(p); err == nil {
		t.Fatal("executed while still voting")
	}
	if err := checkExecutable(blockchainbridge.FinalizedProposal{}); err == nil {
		t.Fatal("executed a proposal that is not open")
	}
}

func TestSchedulingCallIsTheSetOnChainSchedulingCall(t *testing.T) {
	on := blockchainbridge.SetOnChainSchedulingCall(true)
	off := blockchainbridge.SetOnChainSchedulingCall(false)
	if bytes.Equal(on, off) || on[len(on)-1] != 1 || off[len(off)-1] != 0 {
		t.Fatalf("on = %x, off = %x: the flag byte must be 1 and 0", on, off)
	}
}

func TestDescribeGovernanceCallNamesTheEffect(t *testing.T) {
	on, err := blockchainbridge.DescribeGovernanceCall(blockchainbridge.SetOnChainSchedulingCall(true))
	if err != nil || !strings.Contains(on, "set_on_chain_scheduling(true)") {
		t.Fatalf("on: %q, %v", on, err)
	}
	var provider [32]byte
	provider[0] = 7
	verify, err := blockchainbridge.DescribeGovernanceCall(blockchainbridge.EncodeVerifyProviderCall(provider))
	if err != nil || !strings.Contains(verify, "Verified") || !strings.Contains(verify, "0x07") {
		t.Fatalf("verify: %q, %v", verify, err)
	}
	if _, err := blockchainbridge.DescribeGovernanceCall([]byte{1, 2, 3}); err == nil {
		t.Fatal("an unknown call was described instead of refused")
	}
}
