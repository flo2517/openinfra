package hybridkem

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"errors"
	"fmt"
)

// Sizes of the X-Wing wire formats (draft-connolly-cfrg-xwing-kem §5.1, which
// match the IANA "HPKE KEM Identifiers" entry for 0x647a).
const (
	// PublicKeySize is the size, in bytes, of an X-Wing encapsulation (public)
	// key: the ML-KEM-768 encapsulation key (1184 bytes) followed by the
	// X25519 public key (32 bytes).
	PublicKeySize = mlkem.EncapsulationKeySize768 + x25519KeySize // 1216

	// PrivateKeySize is the size, in bytes, of an X-Wing decapsulation (secret)
	// key: the 32-byte seed from which both component keys are derived.
	PrivateKeySize = 32

	// EncapsulationSize is the size, in bytes, of an X-Wing encapsulation
	// (ciphertext): the ML-KEM-768 ciphertext (1088 bytes) followed by the
	// X25519 ephemeral public key (32 bytes).
	EncapsulationSize = mlkem.CiphertextSize768 + x25519KeySize // 1120

	// SharedSecretSize is the size, in bytes, of the X-Wing shared secret.
	SharedSecretSize = 32

	// TagSize is the size, in bytes, of the ChaCha20-Poly1305 authentication
	// tag that Seal appends to the plaintext.
	TagSize = 16
)

// x25519KeySize is the size, in bytes, of an X25519 public key or scalar.
const x25519KeySize = 32

// The OpenInfra HPKE suite identifiers. All three are registered: the KEM ID
// 0x647a in the IANA "HPKE KEM Identifiers" registry (X-Wing, reference
// draft-connolly-cfrg-xwing-kem / draft-ietf-hpke-pq), the KDF and AEAD IDs in
// RFC 9180.
const (
	// KEMID is the HPKE KEM identifier of X-Wing (MLKEM768-X25519).
	KEMID = 0x647a

	// KDFID is the HPKE KDF identifier of HKDF-SHA256 (RFC 9180).
	KDFID = 0x0001

	// AEADID is the HPKE AEAD identifier of ChaCha20-Poly1305 (RFC 9180).
	AEADID = 0x0003
)

// xwingLabel is the X-Wing combiner domain-separation label: the six bytes
// 5c2e2f2f5e5c, the ASCII "\./" followed by "/^\" (draft-connolly-cfrg-xwing-kem
// §5.3).
var xwingLabel = []byte(`\.//^\`)

// kemXWing is the Go standard library's X-Wing implementation
// (crypto/hpke.MLKEM768X25519), the same one Go's CI checks against the
// draft-ietf-hpke-pq vectors.
var kemXWing = hpke.MLKEM768X25519()

// Typed errors. Use errors.Is to test for them.
var (
	// ErrInvalidPublicKey reports a public key that is not a well-formed
	// 1216-byte X-Wing encapsulation key.
	ErrInvalidPublicKey = errors.New("hybridkem: invalid public key")

	// ErrInvalidPrivateKey reports a private key that is not a well-formed
	// 32-byte X-Wing decapsulation seed.
	ErrInvalidPrivateKey = errors.New("hybridkem: invalid private key")

	// ErrInvalidEncapsulation reports an encapsulation (or envelope) whose
	// length or encoding is invalid.
	ErrInvalidEncapsulation = errors.New("hybridkem: invalid encapsulation")

	// ErrOpen reports that an envelope could not be opened: the AEAD
	// authentication failed, the encapsulation does not decapsulate, or the
	// info does not match. Any of these means the envelope was tampered with,
	// was made for another key or another context, or is corrupt.
	ErrOpen = errors.New("hybridkem: open failed")
)

// PublicKey is an X-Wing encapsulation (public) key: the key a provider
// publishes — through pallet-provider-registry's set_encryption_key (issue
// #229) — so tenants can encrypt the workload-spec envelope to it.
//
// Wire format (draft-connolly-cfrg-xwing-kem §5.1), 1216 bytes:
//
//	ML-KEM-768 encapsulation key (1184) || X25519 public key (32)
type PublicKey struct {
	kem hpke.PublicKey
}

// PrivateKey is an X-Wing decapsulation (secret) key: the 32-byte seed from
// which both component keys are derived (SHAKE256, §5.2). It never leaves the
// Agent that generated it.
type PrivateKey struct {
	seed [PrivateKeySize]byte
	kem  hpke.PrivateKey
}

// GenerateKey creates a new X-Wing key pair using crypto/rand.
func GenerateKey() (*PublicKey, *PrivateKey, error) {
	sk, err := kemXWing.GenerateKey()
	if err != nil {
		return nil, nil, fmt.Errorf("hybridkem: generate key: %w", err)
	}
	seed, err := sk.Bytes()
	if err != nil {
		return nil, nil, fmt.Errorf("hybridkem: serialize generated key: %w", err)
	}
	var seedArr [PrivateKeySize]byte
	copy(seedArr[:], seed)
	return &PublicKey{kem: sk.PublicKey()}, &PrivateKey{seed: seedArr, kem: sk}, nil
}

// NewPublicKey parses a 1216-byte X-Wing encapsulation key (PublicKeySize
// bytes, ML-KEM-768 part first). It returns ErrInvalidPublicKey for a wrong
// length or an encoding the KEM rejects. Note that Go's KEM does not
// content-validate the ML-KEM-768 part, so right-length garbage can parse;
// the envelope's AEAD is the real gate at Open time, and issue #229's
// on-chain set_encryption_key is the gate at publish time.
func NewPublicKey(b []byte) (*PublicKey, error) {
	if len(b) != PublicKeySize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidPublicKey, PublicKeySize, len(b))
	}
	k, err := kemXWing.NewPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPublicKey, err)
	}
	return &PublicKey{kem: k}, nil
}

// Bytes returns the wire-format public key (1216 bytes). The result is a fresh
// copy safe to store or publish.
func (pk *PublicKey) Bytes() []byte {
	return pk.kem.Bytes()
}

// NewPrivateKey parses a 32-byte X-Wing decapsulation seed
// (PrivateKeySize bytes). It returns ErrInvalidPrivateKey for a wrong length.
func NewPrivateKey(b []byte) (*PrivateKey, error) {
	if len(b) != PrivateKeySize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidPrivateKey, PrivateKeySize, len(b))
	}
	k, err := kemXWing.NewPrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPrivateKey, err)
	}
	var seed [PrivateKeySize]byte
	copy(seed[:], b)
	return &PrivateKey{seed: seed, kem: k}, nil
}

// Bytes returns the 32-byte decapsulation seed. The result is a fresh copy.
func (sk *PrivateKey) Bytes() []byte {
	b := make([]byte, PrivateKeySize)
	copy(b, sk.seed[:])
	return b
}

// PublicKey returns the encapsulation key corresponding to sk.
func (sk *PrivateKey) PublicKey() *PublicKey {
	return &PublicKey{kem: sk.kem.PublicKey()}
}

// Encapsulate runs the X-Wing encapsulation (draft-connolly-cfrg-xwing-kem
// §5.4) against pk: an ephemeral X25519 key pair and an ML-KEM-768
// encapsulation are generated, and their shared secrets are combined with the
// X-Wing combiner (§5.3). It returns the 32-byte shared secret and the
// 1120-byte encapsulation (ML-KEM-768 ciphertext || X25519 ephemeral public
// key).
func Encapsulate(pk *PublicKey) (sharedSecret [SharedSecretSize]byte, enc []byte, err error) {
	pkBytes := pk.Bytes()
	pqSize := mlkem.EncapsulationKeySize768
	pkX := pkBytes[pqSize:]

	mlkemPK, err := mlkem.NewEncapsulationKey768(pkBytes[:pqSize])
	if err != nil {
		return sharedSecret, nil, fmt.Errorf("%w: %v", ErrInvalidPublicKey, err)
	}

	// Ephemeral X25519 side (§5.4): ek_X = random(32), ct_X = X25519(ek_X,
	// base), ss_X = X25519(ek_X, pk_X).
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return sharedSecret, nil, fmt.Errorf("hybridkem: ephemeral X25519 key: %w", err)
	}
	remoteX, err := ecdh.X25519().NewPublicKey(pkX)
	if err != nil {
		return sharedSecret, nil, fmt.Errorf("%w: %v", ErrInvalidPublicKey, err)
	}
	ssX, err := ephemeral.ECDH(remoteX)
	if err != nil {
		return sharedSecret, nil, fmt.Errorf("hybridkem: X25519 shared secret: %w", err)
	}
	ctX := ephemeral.PublicKey().Bytes()

	// ML-KEM-768 side (§5.4): (ss_M, ct_M) = ML-KEM-768.Encaps(pk_M).
	ssPQ, ctPQ := mlkemPK.Encapsulate()

	ss, enc := assemble(ssPQ, ctPQ, ssX, ctX, pkX)
	return ss, enc, nil
}

// Decapsulate runs the X-Wing decapsulation (draft-connolly-cfrg-xwing-kem
// §5.5): it expands sk's seed into the component keys, recovers both shared
// secrets from enc, and recombines them with the X-Wing combiner (§5.3).
//
// Per FIPS 203 §7.3 (implicit rejection), a corrupted or foreign encapsulation
// does not fail here — it yields a different shared secret. Callers that need
// authentication must use the HPKE envelope API (Seal/Open), whose AEAD layer
// rejects any mismatch with ErrOpen.
func Decapsulate(enc []byte, sk *PrivateKey) (sharedSecret [SharedSecretSize]byte, err error) {
	if len(enc) != EncapsulationSize {
		return sharedSecret, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidEncapsulation, EncapsulationSize, len(enc))
	}

	// Expand the seed exactly as crypto/hpke's hybrid KEM does:
	// SHAKE256(seed) → ML-KEM-768 d||z seed (64 bytes) || X25519 scalar (32
	// bytes). The retry loop mirrors crypto/hpke; X25519's NewPrivateKey
	// cannot fail on a 32-byte scalar outside FIPS-only mode, so in practice
	// it never iterates.
	s := sha3.NewSHAKE256()
	s.Write(sk.seed[:])
	seedPQ := make([]byte, mlkem.SeedSize)
	s.Read(seedPQ)
	mlkemSK, err := mlkem.NewDecapsulationKey768(seedPQ)
	if err != nil {
		return sharedSecret, fmt.Errorf("%w: %v", ErrInvalidPrivateKey, err)
	}
	seedT := make([]byte, x25519KeySize)
	var xSK *ecdh.PrivateKey
	for attempt := 0; attempt < 4; attempt++ {
		s.Read(seedT)
		xSK, err = ecdh.X25519().NewPrivateKey(seedT)
		if err == nil {
			break
		}
	}
	if err != nil {
		return sharedSecret, fmt.Errorf("%w: X25519 scalar: %v", ErrInvalidPrivateKey, err)
	}

	// ML-KEM-768 side: ss_M = ML-KEM-768.Decap(ct_M, sk_M) (implicit
	// rejection on a bad ct_M).
	ssPQ, err := mlkemSK.Decapsulate(enc[:mlkem.CiphertextSize768])
	if err != nil {
		return sharedSecret, fmt.Errorf("hybridkem: ML-KEM decapsulation: %w", err)
	}

	// X25519 side: ss_X = X25519(sk_X, ct_X).
	ctX := enc[mlkem.CiphertextSize768:]
	remoteX, err := ecdh.X25519().NewPublicKey(ctX)
	if err != nil {
		return sharedSecret, fmt.Errorf("%w: X25519 part: %v", ErrInvalidEncapsulation, err)
	}
	ssX, err := xSK.ECDH(remoteX)
	if err != nil {
		// An all-zero ECDH output (a low-order ct_X) fails closed here;
		// legitimate encapsulations never produce one.
		return sharedSecret, fmt.Errorf("%w: X25519 shared secret: %v", ErrInvalidEncapsulation, err)
	}

	ss, _ := assemble(ssPQ, enc[:mlkem.CiphertextSize768], ssX, ctX, xSK.PublicKey().Bytes())
	return ss, nil
}

// assemble applies the X-Wing combiner (§5.3) and lays out the encapsulation
// (§5.4): ct = ct_M || ct_X. It is shared by the production Encapsulate and
// by the derandomized test path, so the official specification vectors verify
// the production combiner and encapsulation layout.
func assemble(ssPQ, ctPQ, ssX, ctX, pkX []byte) ([SharedSecretSize]byte, []byte) {
	// Combiner (§5.3): SHA3-256(ss_M || ss_X || ct_X || pk_X || label).
	h := sha3.New256()
	h.Write(ssPQ)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(pkX)
	h.Write(xwingLabel)
	var sharedSecret [SharedSecretSize]byte
	copy(sharedSecret[:], h.Sum(nil))

	enc := make([]byte, 0, EncapsulationSize)
	enc = append(enc, ctPQ...)
	enc = append(enc, ctX...)
	return sharedSecret, enc
}

// Seal encrypts plaintext to pk with HPKE base mode (RFC 9180) using the
// OpenInfra suite: KEM 0x647a (X-Wing), KDF 0x0001 (HKDF-SHA256), AEAD 0x0003
// (ChaCha20-Poly1305). The info is bound into the key schedule (RFC 9180 §4):
// Open must be given the same info. Per ADR-045 §3 the caller (issue #229)
// composes info as "openinfra-spec-envelope-v2\0" || genesis_hash ||
// lease_id; this package does not compose it.
//
// The returned envelope is the encapsulation (EncapsulationSize bytes)
// followed by the ChaCha20-Poly1305 ciphertext (plaintext + TagSize bytes).
func Seal(pk *PublicKey, info, plaintext []byte) ([]byte, error) {
	envelope, err := hpke.Seal(pk.kem, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, plaintext)
	if err != nil {
		return nil, fmt.Errorf("hybridkem: seal: %w", err)
	}
	return envelope, nil
}

// SealWithAAD is Seal with additional authenticated data: aad is bound into
// the AEAD (not into the key schedule) and must be given to OpenWithAAD. It
// returns the same envelope layout as Seal.
func SealWithAAD(pk *PublicKey, info, aad, plaintext []byte) ([]byte, error) {
	enc, sender, err := hpke.NewSender(pk.kem, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info)
	if err != nil {
		return nil, fmt.Errorf("hybridkem: seal: %w", err)
	}
	ciphertext, err := sender.Seal(aad, plaintext)
	if err != nil {
		return nil, fmt.Errorf("hybridkem: seal: %w", err)
	}
	envelope := make([]byte, 0, len(enc)+len(ciphertext))
	envelope = append(envelope, enc...)
	envelope = append(envelope, ciphertext...)
	return envelope, nil
}

// Open decrypts an envelope produced by Seal or SealWithAAD (with a nil aad),
// given the recipient's private key and the same info the sender used. It
// returns ErrInvalidEncapsulation for a too-short envelope and ErrOpen when
// authentication or decryption fails — including when the envelope was made
// for another key, another info (another lease or chain), or tampered with.
func Open(sk *PrivateKey, info, envelope []byte) ([]byte, error) {
	return OpenWithAAD(sk, info, nil, envelope)
}

// OpenWithAAD is Open with the additional authenticated data given to
// SealWithAAD.
func OpenWithAAD(sk *PrivateKey, info, aad, envelope []byte) ([]byte, error) {
	if len(envelope) < EncapsulationSize+TagSize {
		return nil, fmt.Errorf("%w: envelope too short: expected at least %d bytes, got %d",
			ErrInvalidEncapsulation, EncapsulationSize+TagSize, len(envelope))
	}
	enc, ciphertext := envelope[:EncapsulationSize], envelope[EncapsulationSize:]
	recipient, err := hpke.NewRecipient(enc, sk.kem, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOpen, err)
	}
	plaintext, err := recipient.Open(aad, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOpen, err)
	}
	return plaintext, nil
}
