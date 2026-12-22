package main

import (
	"bytes"
	"strings"
	"testing"
)

func escrowFundArgs(overrides map[string]string) []string {
	values := map[string]string{
		"--wallet": "/tmp/tenant.key", "--chain": "ws://127.0.0.1:9944", "--lease": "7",
		"--provider": strings.Repeat("ab", 32), "--max-charge": "5000", "--price-cpu": "1",
		"--price-ram": "2", "--price-storage": "3", "--price-network": "4", "--schema": "1",
	}
	for k, v := range overrides {
		values[k] = v
	}
	var args []string
	for _, k := range []string{"--wallet", "--chain", "--lease", "--provider", "--max-charge", "--price-cpu", "--price-ram", "--price-storage", "--price-network", "--schema"} {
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
	if err := checkFundable(true, tenant, tenant, "", false); err != nil {
		t.Fatalf("tenant's own lease with no escrow must pass: %v", err)
	}
	if err := checkFundable(false, tenant, tenant, "", false); err == nil {
		t.Error("a lease not on chain must be refused")
	}
	if err := checkFundable(true, other, tenant, "", false); err == nil || !strings.Contains(err.Error(), "consumer") {
		t.Errorf("another tenant's lease must be refused, got %v", err)
	}
	if err := checkFundable(true, tenant, tenant, "Funded", true); err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("a funded lease must be refused, got %v", err)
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
