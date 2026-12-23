package main

import (
	"encoding/hex"
	"strings"
	"testing"

	"golang.org/x/crypto/blake2b"

	"github.com/openinfra/network/pkg/tenantclient"
)

func TestCheckEscrowBalanceRefusesACapTheTenantCannotReserve(t *testing.T) {
	if err := checkEscrowBalance(1120, 10000); err == nil || !strings.Contains(err.Error(), "below the max charge") {
		t.Fatalf("1120 free against a 10000 cap: want a named refusal, got %v", err)
	}
	if err := checkEscrowBalance(1120, 500); err != nil {
		t.Fatalf("1120 free against a 500 cap: %v", err)
	}
	if err := checkEscrowBalance(500, 500); err != nil {
		t.Fatalf("an exact balance is enough: %v", err)
	}
}

func TestExtrinsicHashInFindsThePendingExtrinsic(t *testing.T) {
	raw := []byte{0x28, 0x02, 0x84, 0xff, 0x01}
	ext := "0x" + hex.EncodeToString(raw)
	sum := blake2b.Sum256(raw)
	hash := "0x" + hex.EncodeToString(sum[:])
	if !tenantclient.ExtrinsicHashIn(hash, []string{"0x00", ext}) {
		t.Fatal("the pending extrinsic's hash must be found")
	}
	if tenantclient.ExtrinsicHashIn("0x00", []string{ext}) {
		t.Fatal("a malformed hash must not match")
	}
	if tenantclient.ExtrinsicHashIn(hash, []string{"0x0102"}) {
		t.Fatal("another extrinsic must not match")
	}
}
