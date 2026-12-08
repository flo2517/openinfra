package hybridkem

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode: %v", err)
	}
	return b
}

// TestXWingSpecVectors checks this package's X-Wing wire format and KEM
// assembly against the official draft-connolly-cfrg-xwing-kem specification
// vectors (spec/test-vectors.txt — the file cloudflare/circl's kem/xwing test
// suite checksums). For each vector:
//
//  1. key generation (§5.2): seed → pk, through NewPrivateKey/PublicKey;
//  2. component derivation (§5.2 expandDecapsulationKey): the SHAKE256
//     expansion Decapsulate performs reproduces the vector's pk;
//  3. derandomized encapsulation (§5.4.1): eseed → (ss, ct), through the same
//     assemble() the production Encapsulate uses. This transitively verifies
//     crypto/mlkem's FIPS 203 KeyGen_internal and Encaps_internal (the
//     ML-KEM-768 layer) byte-for-byte;
//  4. decapsulation (§5.5): Decapsulate(ct, sk) == ss, through the production
//     API.
func TestXWingSpecVectors(t *testing.T) {
	for _, v := range xwingVectors {
		t.Run(v.name, func(t *testing.T) {
			seed := mustHex(t, v.seed)
			eseed := mustHex(t, v.eseed)
			wantPK := mustHex(t, v.pk)
			wantCT := mustHex(t, v.ct)
			wantSS := mustHex(t, v.ss)

			// 1. Key generation. In the X-Wing vectors the decapsulation key
			// is the seed itself.
			sk, err := NewPrivateKey(seed)
			if err != nil {
				t.Fatalf("NewPrivateKey: %v", err)
			}
			if !bytes.Equal(sk.Bytes(), seed) {
				t.Errorf("sk.Bytes() = %x, want the seed %x", sk.Bytes(), seed)
			}
			if gotPK := sk.PublicKey().Bytes(); !bytes.Equal(gotPK, wantPK) {
				t.Errorf("pk mismatch:\ngot  %x\nwant %x", gotPK, wantPK)
			}

			// 2. Component derivation, the path Decapsulate takes.
			sh := sha3.NewSHAKE256()
			sh.Write(seed)
			expanded := make([]byte, 96)
			sh.Read(expanded)
			mlkemSK, err := mlkem.NewDecapsulationKey768(expanded[:64])
			if err != nil {
				t.Fatalf("mlkem keygen from d||z: %v", err)
			}
			xSK, err := ecdh.X25519().NewPrivateKey(expanded[64:])
			if err != nil {
				t.Fatalf("x25519 scalar: %v", err)
			}
			derivedPK := append(mlkemSK.EncapsulationKey().Bytes(), xSK.PublicKey().Bytes()...)
			if !bytes.Equal(derivedPK, wantPK) {
				t.Errorf("component-derived pk mismatch:\ngot  %x\nwant %x", derivedPK, wantPK)
			}

			// 3. Derandomized encapsulation.
			gotSS, gotCT := encapsulateDerand(t, wantPK, eseed)
			if !bytes.Equal(gotCT, wantCT) {
				t.Errorf("ct mismatch:\ngot  %x\nwant %x", gotCT, wantCT)
			}
			if !bytes.Equal(gotSS[:], wantSS) {
				t.Errorf("ss mismatch:\ngot  %x\nwant %x", gotSS, wantSS)
			}

			// 4. Decapsulation, production API.
			gotSS2, err := Decapsulate(wantCT, sk)
			if err != nil {
				t.Fatalf("Decapsulate: %v", err)
			}
			if !bytes.Equal(gotSS2[:], wantSS) {
				t.Errorf("Decapsulate ss mismatch:\ngot  %x\nwant %x", gotSS2, wantSS)
			}
		})
	}
}

// encapsulateDerand implements the derandomized X-Wing encapsulation
// (draft-connolly-cfrg-xwing-kem §5.4.1) for known-answer tests, using
// crypto/mlkem/mlkemtest.Encapsulate768 (FIPS 203 Encaps_internal). It shares
// assemble() with the production Encapsulate, so matching the official vectors
// verifies the production combiner and encapsulation layout. eseed[0:32] feeds
// ML-KEM; eseed[32:64] is the X25519 ephemeral scalar.
func encapsulateDerand(t *testing.T, pkBytes, eseed []byte) ([SharedSecretSize]byte, []byte) {
	t.Helper()
	pqSize := mlkem.EncapsulationKeySize768
	pkX := pkBytes[pqSize:]

	mlkemPK, err := mlkem.NewEncapsulationKey768(pkBytes[:pqSize])
	if err != nil {
		t.Fatalf("mlkem encapsulation key: %v", err)
	}
	remoteX, err := ecdh.X25519().NewPublicKey(pkX)
	if err != nil {
		t.Fatalf("x25519 public key: %v", err)
	}
	ephemeral, err := ecdh.X25519().NewPrivateKey(eseed[32:])
	if err != nil {
		t.Fatalf("x25519 ephemeral scalar: %v", err)
	}
	ssX, err := ephemeral.ECDH(remoteX)
	if err != nil {
		t.Fatalf("x25519 shared secret: %v", err)
	}
	ctX := ephemeral.PublicKey().Bytes()
	ssPQ, ctPQ, err := mlkemtest.Encapsulate768(mlkemPK, eseed[:32])
	if err != nil {
		t.Fatalf("mlkem encapsulate: %v", err)
	}
	return assemble(ssPQ, ctPQ, ssX, ctX, pkX)
}

// TestHPKEPQVector checks key serialization, DeriveKeyPair and the RFC 9180
// key schedule against the official draft-ietf-hpke-pq base-mode vector for
// our exact suite (KEM 0x647a X-Wing, KDF 0x0001 HKDF-SHA256, AEAD 0x0003
// ChaCha20Poly1305), shipped with Go 1.26 as crypto/hpke/testdata/hpke-pq.json
// and run by Go's own CI. The vector's deterministic encapsulation (ikmE) is
// not reproducible through the public crypto API, so this test covers the
// deterministic parts: key derivation, key serialization and the key schedule.
func TestHPKEPQVector(t *testing.T) {
	skRm := mustHex(t, pqVectorSkRm)
	pkRm := mustHex(t, pqVectorPkRm)

	// Key serialization: the vector's decapsulation key derives the vector's
	// encapsulation key, and round-trips.
	sk, err := NewPrivateKey(skRm)
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	if !bytes.Equal(sk.Bytes(), skRm) {
		t.Error("private key round-trip changed the seed")
	}
	if got := sk.PublicKey().Bytes(); !bytes.Equal(got, pkRm) {
		t.Errorf("pk mismatch:\ngot  %x\nwant %x", got, pkRm)
	}

	// DeriveKeyPair (RFC 9180 §7.1.3): the vector's ikmR derives skRm.
	derived, err := kemXWing.DeriveKeyPair(mustHex(t, pqVectorIkmR))
	if err != nil {
		t.Fatalf("DeriveKeyPair: %v", err)
	}
	derivedBytes, err := derived.Bytes()
	if err != nil {
		t.Fatalf("derived.Bytes: %v", err)
	}
	if !bytes.Equal(derivedBytes, skRm) {
		t.Errorf("DeriveKeyPair(ikmR) mismatch:\ngot  %x\nwant %x", derivedBytes, skRm)
	}

	// The RFC 9180 §4 key schedule, transcribed below, must reproduce the
	// vector's suite ID, key, base_nonce and exporter_secret.
	key, baseNonce, exporterSecret := keyScheduleBaseMode(mustHex(t, pqVectorSharedSecret), mustHex(t, pqVectorInfo))
	if got := suiteIDBytes(); !bytes.Equal(got, mustHex(t, pqVectorSuiteID)) {
		t.Errorf("suite_id mismatch:\ngot  %x\nwant %s", got, pqVectorSuiteID)
	}
	for _, c := range []struct {
		name      string
		got, want []byte
	}{
		{"key", key, mustHex(t, pqVectorKey)},
		{"base_nonce", baseNonce, mustHex(t, pqVectorBaseNonce)},
		{"exporter_secret", exporterSecret, mustHex(t, pqVectorExporterSecret)},
	} {
		if !bytes.Equal(c.got, c.want) {
			t.Errorf("%s mismatch:\ngot  %x\nwant %x", c.name, c.got, c.want)
		}
	}
}

// TestKEMCrossCheckWithHPKELayer bridges this package's KEM-level code and
// crypto/hpke's: Seal runs inside crypto/hpke (whose X-Wing implementation Go's
// CI checks against the official vectors); this test decapsulates the
// resulting envelope's encapsulation with our own Decapsulate, re-derives the
// RFC 9180 key schedule from the shared secret it returns, and opens the AEAD
// ciphertext directly. If our KEM-level assembly diverged from crypto/hpke's,
// the shared secret — and therefore the AEAD open — would fail.
func TestKEMCrossCheckWithHPKELayer(t *testing.T) {
	pk, sk, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	info := []byte("openinfra cross-check info")
	plaintext := []byte("the workload spec bytes for this lease")

	envelope, err := Seal(pk, info, plaintext)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	sharedSecret, err := Decapsulate(envelope[:EncapsulationSize], sk)
	if err != nil {
		t.Fatalf("Decapsulate: %v", err)
	}
	key, baseNonce, _ := keyScheduleBaseMode(sharedSecret[:], info)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatalf("chacha20poly1305: %v", err)
	}
	got, err := aead.Open(nil, baseNonce, envelope[EncapsulationSize:], nil)
	if err != nil {
		t.Fatalf("AEAD open with the cross-checked secret: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Error("plaintext mismatch")
	}
}

// keyScheduleBaseMode implements the RFC 9180 §4 base-mode key schedule for
// the OpenInfra suite (KEM 0x647a, KDF 0x0001 HKDF-SHA256, AEAD 0x0003
// ChaCha20Poly1305). It is a test-side transcription, checked against the
// official HPKE-PQ vector above, used to cross-check this package's KEM-level
// code against crypto/hpke's. The production Seal/Open path runs the key
// schedule inside crypto/hpke.
func keyScheduleBaseMode(sharedSecret, info []byte) (key, baseNonce, exporterSecret []byte) {
	sid := suiteIDBytes()

	labeledExtract := func(salt, label, ikm []byte) []byte {
		labeledIKM := make([]byte, 0, len("HPKE-v1")+len(sid)+len(label)+len(ikm))
		labeledIKM = append(labeledIKM, []byte("HPKE-v1")...)
		labeledIKM = append(labeledIKM, sid...)
		labeledIKM = append(labeledIKM, label...)
		labeledIKM = append(labeledIKM, ikm...)
		prk, err := hkdf.Extract(sha256.New, labeledIKM, salt)
		if err != nil {
			panic(err)
		}
		return prk
	}
	labeledExpand := func(prk, label, info []byte, l int) []byte {
		labeledInfo := make([]byte, 0, 2+len("HPKE-v1")+len(sid)+len(label)+len(info))
		labeledInfo = binary.BigEndian.AppendUint16(labeledInfo, uint16(l))
		labeledInfo = append(labeledInfo, []byte("HPKE-v1")...)
		labeledInfo = append(labeledInfo, sid...)
		labeledInfo = append(labeledInfo, label...)
		labeledInfo = append(labeledInfo, info...)
		out, err := hkdf.Expand(sha256.New, prk, string(labeledInfo), l)
		if err != nil {
			panic(err)
		}
		return out
	}

	// Base mode: psk = "" and psk_id = "" (RFC 9180 §4); mode_base = 0.
	pskIDHash := labeledExtract(nil, []byte("psk_id_hash"), nil)
	infoHash := labeledExtract(nil, []byte("info_hash"), info)
	ksContext := append([]byte{0x00}, pskIDHash...)
	ksContext = append(ksContext, infoHash...)

	secret := labeledExtract(sharedSecret, []byte("secret"), nil)
	key = labeledExpand(secret, []byte("key"), ksContext, 32)
	baseNonce = labeledExpand(secret, []byte("base_nonce"), ksContext, 12)
	exporterSecret = labeledExpand(secret, []byte("exp"), ksContext, 32)
	return key, baseNonce, exporterSecret
}

func suiteIDBytes() []byte {
	sid := make([]byte, 0, 10)
	sid = append(sid, []byte("HPKE")...)
	sid = binary.BigEndian.AppendUint16(sid, KEMID)
	sid = binary.BigEndian.AppendUint16(sid, KDFID)
	sid = binary.BigEndian.AppendUint16(sid, AEADID)
	return sid
}

// TestSuiteIsRFC9180Compliant documents that the OpenInfra suite is a valid
// RFC 9180 suite shape: the suite ID is "HPKE" || KEM || KDF || AEAD, and the
// KEM is one whose identifier IANA has registered.
func TestSuiteIsRFC9180Compliant(t *testing.T) {
	if got, want := suiteIDBytes(), []byte{0x48, 0x50, 0x4b, 0x45, 0x64, 0x7a, 0x00, 0x01, 0x00, 0x03}; !bytes.Equal(got, want) {
		t.Errorf("suite ID = %x, want %x", got, want)
	}
	// Go's crypto/hpke accepts the suite through its ID-based constructors.
	kem, err := hpke.NewKEM(KEMID)
	if err != nil {
		t.Fatalf("hpke.NewKEM(%#04x): %v", KEMID, err)
	}
	if kem.ID() != KEMID {
		t.Errorf("hpke.NewKEM(%#04x).ID() = %#04x", KEMID, kem.ID())
	}
}
