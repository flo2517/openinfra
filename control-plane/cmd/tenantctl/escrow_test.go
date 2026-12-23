package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/pkg/tenantclient"
)

func escrowFundArgs(overrides map[string]string) []string {
	values := map[string]string{
		"--wallet": "/tmp/tenant.key", "--chain": "ws://127.0.0.1:9944", "--lease": "7",
		"--provider": strings.Repeat("ab", 32), "--max-charge": "5000", "--price-cpu": "1",
		"--price-ram": "2", "--price-storage": "3", "--price-network": "4", "--schema": "1",
		"--cpu-millicores": "500", "--ram-mb": "256", "--storage-gb": "10", "--network-mb-per-second": "7",
	}
	for k, v := range overrides {
		values[k] = v
	}
	var args []string
	for _, k := range []string{"--wallet", "--chain", "--lease", "--provider", "--max-charge", "--price-cpu", "--price-ram", "--price-storage", "--price-network", "--schema", "--cpu-millicores", "--ram-mb", "--storage-gb", "--network-mb-per-second"} {
		if v := values[k]; v != "" {
			args = append(args, k, v)
		}
	}
	return args
}

func TestParseEscrowFundReadsEveryFlag(t *testing.T) {
	var stderr bytes.Buffer
	req, err := parseEscrowFund(escrowFundArgs(nil), &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if req.lease != 7 || req.maxCharge != 5000 || req.schema != 1 || req.waitSeconds != 120 || req.yes {
		t.Fatalf("parsed %+v", req)
	}
	if req.price.CPUCoreSecond != 1 || req.price.RAMMBSecond != 2 || req.price.StorageGBSecond != 3 || req.price.NetworkMB != 4 {
		t.Fatalf("price %+v", req.price)
	}
	if want := (blockchainbridge.OnchainUsageLimits{CPUMillicores: 500, RAMMB: 256, StorageGB: 10, NetworkMBPerSecond: 7}); req.limits != want {
		t.Fatalf("limits %+v", req.limits)
	}
	if req.provider[0] != 0xab || req.provider[31] != 0xab {
		t.Fatalf("provider not decoded: %x", req.provider)
	}
}

func TestParseEscrowFundRefusesMissingAndBadFlags(t *testing.T) {
	cases := map[string][]string{
		"missing wallet":    escrowFundArgs(map[string]string{"--wallet": ""}),
		"zero max charge":   escrowFundArgs(map[string]string{"--max-charge": "0"}),
		"short provider":    escrowFundArgs(map[string]string{"--provider": "abcd"}),
		"non-numeric lease": escrowFundArgs(map[string]string{"--lease": "seven"}),
		"schema over u16":   escrowFundArgs(map[string]string{"--schema": "70000"}),
		"negative price":    escrowFundArgs(map[string]string{"--price-cpu": "-1"}),
		"zero wait":         append(escrowFundArgs(nil), "--wait-secs", "0"),
		"missing limit":     escrowFundArgs(map[string]string{"--ram-mb": ""}),
		"cpu over u32":      escrowFundArgs(map[string]string{"--cpu-millicores": "4294967296"}),
		"negative limit":    escrowFundArgs(map[string]string{"--network-mb-per-second": "-1"}),
	}
	for name, args := range cases {
		var stderr bytes.Buffer
		if _, err := parseEscrowFund(args, &stderr); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestCheckFundableRefusesWhatTheChainWouldRefuse(t *testing.T) {
	tenant := [32]byte{1}
	other := [32]byte{2}
	provider := [32]byte{9}
	active := tenantclient.FinalizedLease{Consumer: tenant, Provider: provider, State: 1}
	none := blockchainbridge.EscrowView{}
	if err := checkFundable(true, active, tenant, provider, none, false); err != nil {
		t.Fatalf("tenant's own active lease with no escrow must pass: %v", err)
	}
	created := tenantclient.FinalizedLease{Consumer: tenant, Provider: provider, State: 0}
	if err := checkFundable(true, created, tenant, provider, none, false); err != nil {
		t.Errorf("a Created lease must pass: %v", err)
	}
	if err := checkFundable(false, active, tenant, provider, none, false); err == nil {
		t.Error("a lease not on chain must be refused")
	}
	if err := checkFundable(true, tenantclient.FinalizedLease{Consumer: other, Provider: provider, State: 1}, tenant, provider, none, false); err == nil || !strings.Contains(err.Error(), "consumer") {
		t.Errorf("another tenant's lease must be refused, got %v", err)
	}
	if err := checkFundable(true, active, tenant, [32]byte{8}, none, false); err == nil || !strings.Contains(err.Error(), "provider") {
		t.Errorf("a wrong provider must be refused, got %v", err)
	}
	for state, name := range map[byte]string{2: "Completed", 3: "Expired", 4: "Disputed"} {
		terminal := tenantclient.FinalizedLease{Consumer: tenant, Provider: provider, State: state}
		if err := checkFundable(true, terminal, tenant, provider, none, false); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("a %s lease must be refused, got %v", name, err)
		}
	}
	funded := blockchainbridge.EscrowView{Payer: other, State: "Funded"}
	if err := checkFundable(true, active, tenant, provider, funded, true); err == nil || !strings.Contains(err.Error(), "already") || !strings.Contains(err.Error(), "payer") {
		t.Errorf("a funded lease must be refused and name the payer, got %v", err)
	}
}

func TestVerifyEscrowMatchesRejectsAnotherPayersEscrow(t *testing.T) {
	signer := [32]byte{1}
	other := [32]byte{2}
	provider := [32]byte{9}
	price := blockchainbridge.OnchainPriceSchedule{CPUCoreSecond: 1, RAMMBSecond: 2, StorageGBSecond: 3, NetworkMB: 4}
	req := escrowFundRequest{provider: provider, maxCharge: 5000, price: price, schema: 1}
	match := blockchainbridge.EscrowView{Payer: signer, Provider: provider, MaxCharge: 5000, Price: price, Schema: 1, State: "Funded"}
	if err := verifyEscrowMatches(match, signer, req); err != nil {
		t.Fatalf("the escrow that was signed must match: %v", err)
	}
	if err := verifyEscrowMatches(blockchainbridge.EscrowView{Payer: other, Provider: provider, MaxCharge: 5000, Price: price, Schema: 1}, signer, req); err == nil || !strings.Contains(err.Error(), "belongs to payer") {
		t.Errorf("another payer's escrow must be named and refused, got %v", err)
	}
	for name, got := range map[string]blockchainbridge.EscrowView{
		"provider": {Payer: signer, Provider: [32]byte{8}, MaxCharge: 5000, Price: price, Schema: 1},
		"cap":      {Payer: signer, Provider: provider, MaxCharge: 1, Price: price, Schema: 1},
		"price":    {Payer: signer, Provider: provider, MaxCharge: 5000, Price: blockchainbridge.OnchainPriceSchedule{}, Schema: 1},
		"schema":   {Payer: signer, Provider: provider, MaxCharge: 5000, Price: price, Schema: 2},
	} {
		if err := verifyEscrowMatches(got, signer, req); err == nil {
			t.Errorf("a different %s must be refused", name)
		}
	}
}

func TestConfirmEscrowFundNeedsAnExplicitYes(t *testing.T) {
	cases := map[string]bool{"y\n": true, "yes\n": true, "YES\n": true, "\n": false, "n\n": false, "": false}
	for input, want := range cases {
		var out bytes.Buffer
		got, err := confirmEscrowFund(strings.NewReader(input), &out)
		if err != nil {
			t.Fatalf("%q: %v", input, err)
		}
		if got != want {
			t.Errorf("input %q: got %v want %v", input, got, want)
		}
	}
}
