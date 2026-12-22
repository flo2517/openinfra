package blockchainbridge

import (
	"bytes"
	"testing"
)

func TestARotatedSignerWrapsEveryCallButATransfer(t *testing.T) {
	identity := [32]byte{7}
	call := []byte{networkValidatorPalletIndex, registerValidatorCallIndex, 1}
	transfer := []byte{balancesPalletIndex, transferAllowDeathCallIndex, 1}
	registrar := &Registrar{account: [32]byte{9}}
	if !bytes.Equal(registrar.signedCall(call), call) || registrar.Account() != registrar.account {
		t.Fatal("a key that was never rotated in does not act for itself")
	}
	registrar.actsFor = &identity
	want := append(append([]byte{keysPalletIndex, keysActAsCallIndex}, identity[:]...), call...)
	if !bytes.Equal(registrar.signedCall(call), want) {
		t.Fatalf("got %x, want %x", registrar.signedCall(call), want)
	}
	if !bytes.Equal(registrar.signedCall(transfer), transfer) {
		t.Fatal("a transfer is signed by the present key itself")
	}
	if registrar.Account() != identity {
		t.Fatal("the account is not the identity")
	}
}

// The layout the runtime signs over (pallet-keys rotation_message) and the
// Agent builds (agent-chain rotation.rs).
func TestKeyRotationMessageLayout(t *testing.T) {
	message := keyRotationMessage([32]byte{1}, [32]byte{2}, [32]byte{3}, [32]byte{4}, 5, 6)
	if len(message) != 25+4*32+8 || string(message[:25]) != keyRotationDomain {
		t.Fatalf("got %d bytes", len(message))
	}
	for i := range 4 {
		if message[25+32*i] != byte(i+1) {
			t.Fatalf("part %d is out of place", i)
		}
	}
	if !bytes.Equal(message[25+4*32:], []byte{5, 0, 0, 0, 6, 0, 0, 0}) {
		t.Fatalf("got %x", message[25+4*32:])
	}
}
