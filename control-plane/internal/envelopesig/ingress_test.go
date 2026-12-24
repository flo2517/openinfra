package envelopesig

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

// TestAnIngressFrameVerifiesOnlyAsAnIngressFrame: the declaration kind's frames and PUTs
// verify under their own kind and under no other (a signature never crosses kinds).
func TestAnIngressFrameVerifiesOnlyAsAnIngressFrame(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var genesis [32]byte
	sealed := []byte("sealed declaration")
	frame := IngressDeclaration.SignFrame(key, genesis, 7, 1_900_000_000, sealed)

	notAfter, got, ok := IngressDeclaration.VerifyFrame(genesis, 7, frame, [32]byte(pub))
	if !ok || notAfter != 1_900_000_000 || string(got) != string(sealed) {
		t.Fatalf("own kind: ok=%v notAfter=%d", ok, notAfter)
	}
	if _, _, ok := ImageLayers.VerifyFrame(genesis, 7, frame, [32]byte(pub)); ok {
		t.Fatal("an ingress frame verified as image layers")
	}
	if _, _, ok := LogGrant.VerifyFrame(genesis, 7, frame, [32]byte(pub)); ok {
		t.Fatal("an ingress frame verified as a log grant")
	}

	put := IngressDeclaration.SignPut(key, genesis, 7, frame)
	if !IngressDeclaration.VerifyPut(genesis, 7, frame, [32]byte(pub), put) {
		t.Fatal("own PUT does not verify")
	}
	if LogGrant.VerifyPut(genesis, 7, frame, [32]byte(pub), put) {
		t.Fatal("an ingress PUT verified as a log grant PUT")
	}
}
