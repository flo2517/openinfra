package tenantclient

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

const testDigest = "1111111111111111111111111111111111111111111111111111111111111111"

func testImage() string { return "docker.io/library/busybox@sha256:" + testDigest }

func TestCreateImageSigningKeyWritesOwnerOnlyAndRefusesReplace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "image.key")
	pub, err := CreateImageSigningKey(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("the key file must be mode 0600, got %v", info.Mode().Perm())
	}
	loaded, err := LoadImageSigningKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loaded.PublicKey(), pub) {
		t.Fatal("the returned public key must be the one a later load uses")
	}
	if _, err := CreateImageSigningKey(path); err == nil {
		t.Fatal("an existing key file must never be replaced")
	}
}

func TestSignImageDigestVerifiesOnlyForItsDigest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "image.key")
	if _, err := CreateImageSigningKey(path); err != nil {
		t.Fatal(err)
	}
	key, err := LoadImageSigningKey(path)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := SignImageDigest(key, testImage())
	if err != nil {
		t.Fatal(err)
	}
	signerID := compositesig.ShortID(signature.PublisherPublicKey)
	digest, _ := hex.DecodeString(testDigest)
	message := append(append(append([]byte{}, digest...), signerID[:]...), byte(compositesig.Composite65))
	if err := compositesig.Verify(signature.PublisherPublicKey, imageSignatureContext, message, signature.Signature); err != nil {
		t.Fatalf("the carried signature must verify under the ADR-052 payload: %v", err)
	}
	other := append([]byte{}, message...)
	other[0] ^= 0xff
	if err := compositesig.Verify(signature.PublisherPublicKey, imageSignatureContext, other, signature.Signature); err == nil {
		t.Fatal("a signature must not verify over a different digest")
	}
}

func TestSignImageDigestRefusesTagsAndWrongKeys(t *testing.T) {
	key, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignImageDigest(key, "docker.io/library/busybox:1.36"); err == nil {
		t.Fatal("a tag-only image must not be signed")
	}
	if _, err := SignImageDigest(key, "busybox@sha256:"+strings.Repeat("A", 64)); err == nil {
		t.Fatal("an uppercase digest must not be signed")
	}
	key87, err := compositesig.GenerateKey(compositesig.Composite87)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignImageDigest(key87, testImage()); err != ErrImageSigningKey {
		t.Fatalf("an ML-DSA-87 key must be refused (ADR-052 Q7), got %v", err)
	}
}

func TestSignedSpecCommitsToTheSignatureButUnsignedSpecDoesNot(t *testing.T) {
	salt := make([]byte, SaltLen)
	inputs := SpecInputs{WorkloadID: "67e55044-10b1-426f-9247-bb680e5fe0c8", Image: testImage(), CPUCores: 0.5, MemoryMB: 128}
	unsigned, err := BuildSpecBytes(inputs, salt)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "image.key")
	if _, err := CreateImageSigningKey(path); err != nil {
		t.Fatal(err)
	}
	key, err := LoadImageSigningKey(path)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := SignImageDigest(key, testImage())
	if err != nil {
		t.Fatal(err)
	}
	inputs.ImageSignatures = append(inputs.ImageSignatures, signature)
	signed, err := BuildSpecBytes(inputs, salt)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(unsigned, signed) {
		t.Fatal("a signed spec must commit to its signatures")
	}
	if !bytes.Contains(signed, signature.Signature) {
		t.Fatal("the signature must be inside the committed spec bytes")
	}
}
