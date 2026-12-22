package blockchainbridge

import "testing"

func TestDecodeProviderStatusReadsTheVariantByte(t *testing.T) {
	value := make([]byte, 65)
	value[64] = ProviderStatusActive
	status, err := decodeProviderStatus(value)
	if err != nil || status != ProviderStatusActive {
		t.Fatalf("want Active, got %d, %v", status, err)
	}
}

func TestDecodeProviderStatusRefusesAWrongLengthAndAnUnknownVariant(t *testing.T) {
	if _, err := decodeProviderStatus(make([]byte, 64)); err == nil {
		t.Fatal("a short value must be refused")
	}
	value := make([]byte, 65)
	value[64] = 9
	if _, err := decodeProviderStatus(value); err == nil {
		t.Fatal("an unknown variant must be refused")
	}
}
