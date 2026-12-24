package envelopesig

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func ingressSigner(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, key
}

// TestAnIngressFrameBindsItsLeaseSlotAndRevision: the signature covers the lease, the slot and
// the revision, so none of them can be changed after signing.
func TestAnIngressFrameBindsItsLeaseSlotAndRevision(t *testing.T) {
	pub, key := ingressSigner(t)
	var genesis [32]byte
	frame := SignIngressFrame(key, genesis, 7, 2, 5, 1_900_000_000, []byte("sealed"))
	consumer := [32]byte(pub)

	got, ok := VerifyIngressFrame(genesis, 7, consumer, frame)
	if !ok || got.Slot != 2 || got.Revision != 5 || got.NotAfter != 1_900_000_000 || string(got.Sealed) != "sealed" {
		t.Fatalf("own frame: ok=%v %+v", ok, got)
	}
	if _, ok := VerifyIngressFrame(genesis, 8, consumer, frame); ok {
		t.Fatal("the frame verified for another lease")
	}
	moved := append([]byte(nil), frame...)
	moved[65] = 3 // the slot byte
	if _, ok := VerifyIngressFrame(genesis, 7, consumer, moved); ok {
		t.Fatal("the frame verified after its slot was changed")
	}
	bumped := append([]byte(nil), frame...)
	bumped[66] = 6 // the revision's low byte
	if _, ok := VerifyIngressFrame(genesis, 7, consumer, bumped); ok {
		t.Fatal("the frame verified after its revision was changed")
	}
}

// TestAnIngressSignatureDoesNotCrossKinds: no frame or PUT of another kind verifies as this one.
func TestAnIngressSignatureDoesNotCrossKinds(t *testing.T) {
	pub, key := ingressSigner(t)
	var genesis [32]byte
	consumer := [32]byte(pub)

	layers := ImageLayers.SignFrame(key, genesis, 7, 1_900_000_000, []byte("sealed"))
	if _, ok := VerifyIngressFrame(genesis, 7, consumer, layers); ok {
		t.Fatal("an image-layers frame verified as an ingress frame")
	}
	put := IngressDeclaration.SignPut(key, genesis, 7, layers)
	if IngressDeclaration.VerifyPut(genesis, 7, layers, consumer, put) == false {
		t.Fatal("own PUT does not verify")
	}
	if LogGrant.VerifyPut(genesis, 7, layers, consumer, put) {
		t.Fatal("an ingress PUT verified as a log-grant PUT")
	}
}

// TestAnIngressFrameWithRevisionZeroIsRefused: the revision floor starts at 1.
func TestAnIngressFrameWithRevisionZeroIsRefused(t *testing.T) {
	pub, key := ingressSigner(t)
	var genesis [32]byte
	frame := SignIngressFrame(key, genesis, 7, 0, 0, 1_900_000_000, []byte("sealed"))
	if _, ok := VerifyIngressFrame(genesis, 7, [32]byte(pub), frame); ok {
		t.Fatal("revision 0 verified")
	}
}
