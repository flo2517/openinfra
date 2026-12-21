package secretupdate

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

// Fixed inputs shared with the Rust mirror (provider-agent agent-core,
// secret_update.rs). The hex vectors below must match there byte for byte.
var (
	vecGenesis  = bytes.Repeat([]byte{0x11}, 32)
	vecLease    = uint64(7)
	vecVersion  = uint64(3)
	vecNotAfter = uint64(1000)
	vecEnvelope = []byte("sealed-envelope-bytes")
)

func vecGenesisArr() (g [32]byte) { copy(g[:], vecGenesis); return }

func TestVectorsMatchRustMirror(t *testing.T) {
	sid := SecretID("db-password")
	if got := hex.EncodeToString(sid[:]); got != vectorSecretIDHex {
		t.Fatalf("secret_id = %s, want %s", got, vectorSecretIDHex)
	}
	d := SigningDigest(vecGenesisArr(), vecLease, sid, vecVersion, vecNotAfter, vecEnvelope)
	if got := hex.EncodeToString(d[:]); got != vectorDigestHex {
		t.Fatalf("digest = %s, want %s", got, vectorDigestHex)
	}
	if got := hex.EncodeToString(Info(vecGenesisArr(), vecLease, sid, vecVersion)); got != vectorInfoHex {
		t.Fatalf("info = %s, want %s", got, vectorInfoHex)
	}
}

func testKey(t *testing.T) *compositesig.PrivateKey {
	t.Helper()
	seed := bytes.Repeat([]byte{0x42}, compositesig.SeedSize)
	k, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSignVerifyRoundTrip(t *testing.T) {
	k := testKey(t)
	sid := SecretID("db-password")
	sig, err := Sign(k, vecGenesisArr(), vecLease, sid, vecVersion, vecNotAfter, vecEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(k.PublicKey(), vecGenesisArr(), vecLease, sid, vecVersion, vecNotAfter, vecEnvelope, sig); err != nil {
		t.Fatalf("valid update refused: %v", err)
	}
}

// Every field the digest binds must change the outcome: a signature made for
// one lease, secret, version, deadline, genesis or envelope never verifies for
// another.
func TestSignatureBindsEveryField(t *testing.T) {
	k := testKey(t)
	pub := k.PublicKey()
	sid := SecretID("db-password")
	sig, err := Sign(k, vecGenesisArr(), vecLease, sid, vecVersion, vecNotAfter, vecEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	otherGenesis := vecGenesisArr()
	otherGenesis[0] ^= 1
	cases := map[string]error{
		"genesis":  Verify(pub, otherGenesis, vecLease, sid, vecVersion, vecNotAfter, vecEnvelope, sig),
		"lease":    Verify(pub, vecGenesisArr(), vecLease+1, sid, vecVersion, vecNotAfter, vecEnvelope, sig),
		"secret":   Verify(pub, vecGenesisArr(), vecLease, SecretID("other"), vecVersion, vecNotAfter, vecEnvelope, sig),
		"version":  Verify(pub, vecGenesisArr(), vecLease, sid, vecVersion+1, vecNotAfter, vecEnvelope, sig),
		"deadline": Verify(pub, vecGenesisArr(), vecLease, sid, vecVersion, vecNotAfter+1, vecEnvelope, sig),
		"envelope": Verify(pub, vecGenesisArr(), vecLease, sid, vecVersion, vecNotAfter, []byte("tampered"), sig),
	}
	for field, err := range cases {
		if err != ErrSignatureInvalid {
			t.Errorf("%s changed: err = %v, want ErrSignatureInvalid", field, err)
		}
	}
}

func TestRefusesWrongKeyAndStrippedSignature(t *testing.T) {
	k := testKey(t)
	sid := SecretID("db-password")
	sig, err := Sign(k, vecGenesisArr(), vecLease, sid, vecVersion, vecNotAfter, vecEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	other, err := compositesig.NewPrivateKey(compositesig.Composite65, bytes.Repeat([]byte{0x43}, compositesig.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(other.PublicKey(), vecGenesisArr(), vecLease, sid, vecVersion, vecNotAfter, vecEnvelope, sig); err != ErrSignatureInvalid {
		t.Errorf("wrong TSI verified: %v", err)
	}
	// Keeping only the Ed25519 half must not verify: both halves are required.
	if err := Verify(k.PublicKey(), vecGenesisArr(), vecLease, sid, vecVersion, vecNotAfter, vecEnvelope, sig[:64]); err != ErrSignatureInvalid {
		t.Errorf("Ed25519-only half verified: %v", err)
	}
	if err := Verify(k.PublicKey(), vecGenesisArr(), vecLease, sid, vecVersion, vecNotAfter, vecEnvelope, nil); err != ErrSignatureInvalid {
		t.Errorf("missing signature verified: %v", err)
	}
}

// A signature made under another surface's context must not verify as a
// secret update over the same digest.
func TestContextSeparatesSurfaces(t *testing.T) {
	k := testKey(t)
	d := SigningDigest(vecGenesisArr(), vecLease, SecretID("db-password"), vecVersion, vecNotAfter, vecEnvelope)
	sig, err := k.Sign("openinfra/eventlog/v1", d[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(k.PublicKey(), vecGenesisArr(), vecLease, SecretID("db-password"), vecVersion, vecNotAfter, vecEnvelope, sig); err != ErrSignatureInvalid {
		t.Errorf("eventlog-context signature verified as a secret update: %v", err)
	}
}

func TestInfoBindsLeaseSecretVersionAndGenesis(t *testing.T) {
	sid := SecretID("db-password")
	base := Info(vecGenesisArr(), vecLease, sid, vecVersion)
	g := vecGenesisArr()
	g[31] ^= 1
	variants := [][]byte{
		Info(g, vecLease, sid, vecVersion),
		Info(vecGenesisArr(), vecLease+1, sid, vecVersion),
		Info(vecGenesisArr(), vecLease, SecretID("other"), vecVersion),
		Info(vecGenesisArr(), vecLease, sid, vecVersion+1),
	}
	for i, v := range variants {
		if bytes.Equal(base, v) {
			t.Errorf("variant %d produced the same info", i)
		}
	}
	if !bytes.HasPrefix(base, []byte(InfoPrefix)) {
		t.Errorf("info does not start with its domain prefix")
	}
}

func TestLittleEndianLeaseIDInInfo(t *testing.T) {
	info := Info(vecGenesisArr(), 1, SecretID("x"), 0)
	off := len(InfoPrefix) + 32
	if !bytes.Equal(info[off:off+8], []byte{1, 0, 0, 0, 0, 0, 0, 0}) {
		t.Fatalf("lease_id encoding = % x, want little-endian", info[off:off+8])
	}
}
