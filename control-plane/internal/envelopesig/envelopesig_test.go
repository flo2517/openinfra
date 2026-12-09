package envelopesig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	schnorrkel "github.com/ChainSafe/go-schnorrkel"

	"github.com/openinfra/network/internal/walletlogin"
)

// The formula is pinned TWO ways (the discipline internal/tenantclient's
// spec-hash test carries): an independent recomputation here, and a committed
// vector computed OUTSIDE this repository (the shell one-liner below), so a
// drift in the prefix, the field order, the lease_id encoding, or the
// envelope-hash step fails a test instead of silently mis-signing a PUT.

// The committed vector, computed with:
//
//	{ printf 'openinfra-envelope-signature-v1\0'; \
//	  printf '\xaa%.0s' $(seq 1 32); \
//	  printf '\x07\x00\x00\x00\x00\x00\x00\x00'; \
//	  printf 'abc' | sha256sum | cut -d' ' -f1 | xxd -r -p; } | sha256sum
//
// (genesis 0xaa..aa, lease_id 7 as LE u64, envelope "abc"; the preimage is
// 104 bytes: 32 prefix + 32 genesis + 8 lease id + 32 envelope hash).
const committedDigestHex = "cf348ecbb023c5a3151df095f836f80dd785171629c3e7f59fcca54ee8139bd9"

func TestDigestMatchesTheCommittedVector(t *testing.T) {
	var genesis [32]byte
	for i := range genesis {
		genesis[i] = 0xaa
	}
	digest := Digest(genesis, 7, []byte("abc"))
	if got := hexOf(digest[:]); got != committedDigestHex {
		t.Fatalf("Digest drifted from the committed vector:\ngot  %s\nwant %s", got, committedDigestHex)
	}
}

func TestDigestIsRecomputedIndependently(t *testing.T) {
	// The ADR-045 Amendment 1 formula, built here from scratch (no call into
	// this package's Digest): domain prefix ++ genesis ++ lease_id LE u64 ++
	// sha256(envelope), sha256'd. A > u32 lease id is deliberate: the field
	// is a u64 (the chain's LeaseId), and a u32-truncating drift must fail.
	var genesis [32]byte
	genesis[0] = 0x11
	genesis[31] = 0x22
	leaseID := uint64(1) << 33 // 0x2_0000_0000: above u32
	envelope := []byte("the envelope's exact bytes")

	inner := sha256.Sum256(envelope)
	preimage := make([]byte, 0, 32+32+8+32)
	preimage = append(preimage, []byte("openinfra-envelope-signature-v1\x00")...)
	preimage = append(preimage, genesis[:]...)
	preimage = append(preimage, binary.LittleEndian.AppendUint64(nil, leaseID)...)
	preimage = append(preimage, inner[:]...)
	if len(preimage) != 104 {
		t.Fatalf("the signed message must be bounded at 104 bytes, got %d", len(preimage))
	}
	want := sha256.Sum256(preimage)

	got := Digest(genesis, leaseID, envelope)
	if got != want {
		t.Fatalf("Digest != the independent recomputation:\ngot  %x\nwant %x", got, want)
	}
}

func TestSignVerifyRoundTripEd25519(t *testing.T) {
	var seed [32]byte
	for i := range seed {
		seed[i] = 0x42
	}
	key := ed25519.NewKeyFromSeed(seed[:])
	var consumer [32]byte
	copy(consumer[:], key.Public().(ed25519.PublicKey))
	var genesis [32]byte
	genesis[0] = 0xcc
	envelope := []byte("sealed spec envelope bytes")

	wire := Sign(key, genesis, 4294967305, envelope)
	if len(wire) != SignatureLen {
		t.Fatalf("the wire shape must be %d bytes (scheme tag ++ 64), got %d", SignatureLen, len(wire))
	}
	if wire[0] != byte(walletlogin.SchemeEd25519) {
		t.Fatalf("the Ed25519 wire shape must carry scheme tag 0, got %d", wire[0])
	}
	if !Verify(genesis, 4294967305, envelope, consumer, wire) {
		t.Fatal("a genuine Ed25519 consumer signature must verify")
	}
}

func TestVerifyAcceptsASr25519ConsumerSignature(t *testing.T) {
	// The mailbox verifies BOTH schemes the runtime's MultiSignature carries
	// (ADR-014's two wallet schemes -- Amendment 1's test 3). The Sr25519
	// wire shape is built here the way a real Sr25519 wallet produces it:
	// Substrate's standard signing context over the digest (the same
	// construction walletlogin's sr25519.go verifies against).
	secretKey, publicKey, err := schnorrkel.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	consumer := publicKey.Encode()
	var genesis [32]byte
	genesis[31] = 0xdd
	envelope := []byte("some envelope")

	digest := Digest(genesis, 9, envelope)
	transcript := schnorrkel.NewSigningContext([]byte("substrate"), digest[:])
	signature, err := secretKey.Sign(transcript)
	if err != nil {
		t.Fatal(err)
	}
	encoded := signature.Encode()
	wire := make([]byte, 0, SignatureLen)
	wire = append(wire, byte(walletlogin.SchemeSr25519))
	wire = append(wire, encoded[:]...)

	if !Verify(genesis, 9, envelope, consumer, wire) {
		t.Fatal("a genuine Sr25519 consumer signature must verify")
	}
}

func TestVerifyRefuses(t *testing.T) {
	var seed [32]byte
	seed[0] = 0x42
	key := ed25519.NewKeyFromSeed(seed[:])
	var consumer [32]byte
	copy(consumer[:], key.Public().(ed25519.PublicKey))
	var genesis [32]byte
	genesis[0] = 0xcc
	envelope := []byte("the envelope")
	valid := Sign(key, genesis, 42, envelope)

	var otherConsumer [32]byte
	otherConsumer[0] = 0x99

	cases := []struct {
		name      string
		genesis   [32]byte
		leaseID   uint64
		envelope  []byte
		consumer  [32]byte
		signature []byte
	}{
		{"a tampered envelope (the stored bytes != the signed hash)", genesis, 42, append(append([]byte{}, envelope...), '!'), consumer, valid},
		{"a signature over another lease_id", genesis, 43, envelope, consumer, valid},
		{"a signature over another genesis", func() [32]byte { var g [32]byte; g[0] = 0xab; return g }(), 42, envelope, consumer, valid},
		{"a signature by a non-consumer", genesis, 42, envelope, otherConsumer, valid},
		{"an unknown scheme tag", genesis, 42, envelope, consumer, withTag(valid, 2)},
		{"a tag outside the MultiSignature range", genesis, 42, envelope, consumer, withTag(valid, 200)},
		{"a 64-byte signature (the tag missing)", genesis, 42, envelope, consumer, valid[1:]},
		{"a 66-byte signature", genesis, 42, envelope, consumer, append(append([]byte{}, valid...), 0)},
		{"an all-zero signature of the right shape", genesis, 42, envelope, consumer, make([]byte, SignatureLen)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if Verify(c.genesis, c.leaseID, c.envelope, c.consumer, c.signature) {
				t.Fatal("expected refusal")
			}
		})
	}
}

func TestVerifyRefusesASignatureOfTheWrongSchemeBytes(t *testing.T) {
	// The adversarial cross-scheme case: a genuine Sr25519 signature wearing
	// the Ed25519 tag (and vice versa) must not verify -- the tag selects the
	// verification, and each scheme's bytes are meaningless under the other.
	var seed [32]byte
	seed[0] = 0x42
	edKey := ed25519.NewKeyFromSeed(seed[:])
	var consumer [32]byte
	copy(consumer[:], edKey.Public().(ed25519.PublicKey))
	var genesis [32]byte
	envelope := []byte("envelope")
	digest := Digest(genesis, 5, envelope)

	// Sr25519 signature bytes under the Ed25519 tag.
	srSecret, _, err := schnorrkel.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	srSignature, err := srSecret.Sign(schnorrkel.NewSigningContext([]byte("substrate"), digest[:]))
	if err != nil {
		t.Fatal(err)
	}
	encoded := srSignature.Encode()
	crossScheme := append([]byte{byte(walletlogin.SchemeEd25519)}, encoded[:]...)
	if Verify(genesis, 5, envelope, consumer, crossScheme) {
		t.Fatal("Sr25519 signature bytes under the Ed25519 tag must not verify")
	}

	// Ed25519 signature bytes under the Sr25519 tag (the consumer here is an
	// Ed25519 public key; Sr25519 verification over it must refuse).
	edSignature := ed25519.Sign(edKey, digest[:])
	crossScheme = append([]byte{byte(walletlogin.SchemeSr25519)}, edSignature...)
	if Verify(genesis, 5, envelope, consumer, crossScheme) {
		t.Fatal("Ed25519 signature bytes under the Sr25519 tag must not verify")
	}
}

func withTag(wire []byte, tag byte) []byte {
	out := append([]byte{}, wire...)
	out[0] = tag
	return out
}

func hexOf(value []byte) string {
	const hexDigits = "0123456789abcdef"
	out := make([]byte, 0, len(value)*2)
	for _, b := range value {
		out = append(out, hexDigits[b>>4], hexDigits[b&0x0f])
	}
	return string(out)
}
