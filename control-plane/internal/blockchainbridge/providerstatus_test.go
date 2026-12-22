package blockchainbridge

import "testing"

func providerValue(owner, key [32]byte, status uint8) []byte {
	value := make([]byte, 0, 65)
	value = append(value, owner[:]...)
	value = append(value, key[:]...)
	return append(value, status)
}

func TestDecodeProviderRecordReadsTheStatusOfTheAccountsOwnRecord(t *testing.T) {
	var account [32]byte
	account[0] = 7
	status, err := decodeProviderRecord(account, providerValue(account, account, ProviderStatusActive))
	if err != nil || status != ProviderStatusActive {
		t.Fatalf("want Active, got %d, %v", status, err)
	}
}

// KS3: a record whose owner or key fields are not the account is refused.
func TestDecodeProviderRecordRefusesAnOwnerOrKeyThatIsNotTheAccount(t *testing.T) {
	var account, other [32]byte
	account[0], other[0] = 7, 9
	if _, err := decodeProviderRecord(account, providerValue(other, account, ProviderStatusActive)); err == nil {
		t.Fatal("an owner that is not the account must be refused")
	}
	if _, err := decodeProviderRecord(account, providerValue(account, other, ProviderStatusActive)); err == nil {
		t.Fatal("a public key that is not the account must be refused")
	}
}

func TestDecodeProviderRecordRefusesAWrongLength(t *testing.T) {
	var account [32]byte
	if _, err := decodeProviderRecord(account, make([]byte, 64)); err == nil {
		t.Fatal("a short value must be refused")
	}
}
