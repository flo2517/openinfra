package blockchainbridge

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestSetTreasuryAccountCallMatchesTheRuntimeSource(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "..", "blockchain", "pallets", "escrow", "src", "lib.rs"))
	if err != nil {
		t.Fatal(err)
	}
	pattern := `(?s)call_index\(7\)\]\s*#\[pallet::weight\([^\n]*\)\]\s*pub fn set_treasury_account\(`
	if !regexp.MustCompile(pattern).Match(source) {
		t.Errorf("the pallet source no longer matches %q", pattern)
	}
	account := [32]byte{0xab}
	want := "1107ab" + hex.EncodeToString(make([]byte, 31))
	if got := hex.EncodeToString(encodeSetTreasuryAccountCall(account)); got != want {
		t.Fatalf("call = %s, want %s", got, want)
	}
}
