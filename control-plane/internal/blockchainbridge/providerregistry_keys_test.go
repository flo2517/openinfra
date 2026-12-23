package blockchainbridge

import (
	"encoding/hex"
	"testing"
)

// A Providers key is the prefix, a 16-byte hash, then the 32-byte account.
func providerKeyFor(account [32]byte) string {
	key := make([]byte, 0, providerRegistryKeyPrefixLen+mapStorageKeySuffixLen)
	key = append(key, twox128([]byte("ProviderRegistry"))...)
	key = append(key, twox128([]byte("Providers"))...)
	key = append(key, make([]byte, 16)...)
	key = append(key, account[:]...)
	return "0x" + hex.EncodeToString(key)
}

// One key that does not decode must not stop the listing: the good keys are
// still returned.
func TestAccountsFromKeysSkipsOneBadKeyAndKeepsTheRest(t *testing.T) {
	var a, b [32]byte
	a[0], b[0] = 1, 2
	keys := []string{providerKeyFor(a), "0xzz", "0x0102", providerKeyFor(b)}
	accounts, skipped, err := accountsFromKeys(keys)
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 2 || accounts[0] != a || accounts[1] != b {
		t.Fatalf("the two good keys must be returned, got %d accounts", len(accounts))
	}
	if skipped != 2 {
		t.Fatalf("the two bad keys must be counted, got %d", skipped)
	}
}

// A page whose keys all fail to decode is an error, not an empty list.
func TestAPageWithNoDecodableKeyIsAnError(t *testing.T) {
	if _, _, err := accountsFromKeys([]string{"0xzz", "0x01"}); err == nil {
		t.Fatal("a non-empty page with no decodable account must be an error")
	}
	if accounts, skipped, err := accountsFromKeys(nil); err != nil || len(accounts) != 0 || skipped != 0 {
		t.Fatal("an empty page is not an error")
	}
}
