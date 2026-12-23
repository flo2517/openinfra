package blockchainbridge

import (
	"bytes"
	"errors"
	"testing"
)

// Golden vectors, computed by hand from the SCALE rules, not from this encoder:
// pallet 26, call index, then the arguments.
func TestGatewayCallsGoldenVectors(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = 0xAB
	}
	reg, err := EncodeGatewayRegisterCall([]byte("gw.example:443"), key)
	if err != nil {
		t.Fatal(err)
	}
	// 0x1a 0x00, compact(14) = 0x38, the 14 bytes, then the key.
	wantPrefix := []byte{0x1a, 0x00, 0x38}
	if !bytes.HasPrefix(reg, wantPrefix) {
		t.Fatalf("register prefix = % x", reg[:3])
	}
	if !bytes.Equal(reg[3:17], []byte("gw.example:443")) {
		t.Fatalf("endpoint bytes = %q", reg[3:17])
	}
	if !bytes.Equal(reg[17:], key[:]) {
		t.Fatal("transport key bytes differ")
	}
	if got := EncodeGatewayDeregisterCall(); !bytes.Equal(got, []byte{0x1a, 0x01}) {
		t.Fatalf("deregister = % x", got)
	}
	if got := EncodeGatewaySetBondAmountCall(100); !bytes.Equal(got, []byte{0x1a, 0x02, 100, 0, 0, 0, 0, 0, 0, 0}) {
		t.Fatalf("set_bond_amount(100) = % x", got)
	}
}

func TestGatewayRegisterRefusesAnOverlongEndpoint(t *testing.T) {
	_, err := EncodeGatewayRegisterCall(make([]byte, 129), [32]byte{})
	if !errors.Is(err, ErrGatewayEndpointTooLong) {
		t.Fatalf("want ErrGatewayEndpointTooLong, got %v", err)
	}
	if _, err := EncodeGatewayRegisterCall(make([]byte, 128), [32]byte{}); err != nil {
		t.Fatalf("128 bytes is the bound and must encode: %v", err)
	}
}

func TestGatewayRegisterRefusesAnEmptyEndpoint(t *testing.T) {
	if _, err := EncodeGatewayRegisterCall(nil, [32]byte{1}); !errors.Is(err, ErrGatewayEndpointEmpty) {
		t.Fatalf("err = %v, want ErrGatewayEndpointEmpty", err)
	}
}
