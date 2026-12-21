package secretupdate

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func consumerKey(t *testing.T) (ed25519.PrivateKey, [32]byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var acct [32]byte
	copy(acct[:], pub)
	return priv, acct
}

// A high-version forgery from anyone other than the lease consumer is refused,
// which is the attack the mailbox must stop: it cannot verify the TSI.
func TestConsumerRefusesForgedHighVersion(t *testing.T) {
	realPriv, consumer := consumerKey(t)
	attackerPriv, _ := consumerKey(t)
	sid := SecretID("db-password")
	tsi := []byte("tsi-signature-bytes")
	forged := SignConsumer(attackerPriv, vecGenesisArr(), vecLease, sid, 1<<40, vecNotAfter, vecEnvelope, tsi)
	if VerifyConsumer(vecGenesisArr(), vecLease, sid, 1<<40, vecNotAfter, vecEnvelope, tsi, consumer, forged) {
		t.Fatal("attacker's high-version update verified as the consumer's")
	}
	real := SignConsumer(realPriv, vecGenesisArr(), vecLease, sid, 3, vecNotAfter, vecEnvelope, tsi)
	if !VerifyConsumer(vecGenesisArr(), vecLease, sid, 3, vecNotAfter, vecEnvelope, tsi, consumer, real) {
		t.Fatal("the consumer's own update refused")
	}
}

// The consumer signature binds every field, including the TSI signature, so a
// valid signature cannot be moved to another lease, secret, version, deadline,
// body or TSI signature.
func TestConsumerSignatureBindsEveryField(t *testing.T) {
	priv, consumer := consumerKey(t)
	sid := SecretID("db-password")
	tsi := []byte("tsi-signature-bytes")
	sig := SignConsumer(priv, vecGenesisArr(), vecLease, sid, 3, vecNotAfter, vecEnvelope, tsi)
	g := vecGenesisArr()
	g[0] ^= 1
	cases := map[string]bool{
		"genesis":  VerifyConsumer(g, vecLease, sid, 3, vecNotAfter, vecEnvelope, tsi, consumer, sig),
		"lease":    VerifyConsumer(vecGenesisArr(), vecLease+1, sid, 3, vecNotAfter, vecEnvelope, tsi, consumer, sig),
		"secret":   VerifyConsumer(vecGenesisArr(), vecLease, SecretID("other"), 3, vecNotAfter, vecEnvelope, tsi, consumer, sig),
		"version":  VerifyConsumer(vecGenesisArr(), vecLease, sid, 4, vecNotAfter, vecEnvelope, tsi, consumer, sig),
		"deadline": VerifyConsumer(vecGenesisArr(), vecLease, sid, 3, vecNotAfter+1, vecEnvelope, tsi, consumer, sig),
		"body":     VerifyConsumer(vecGenesisArr(), vecLease, sid, 3, vecNotAfter, []byte("other"), tsi, consumer, sig),
		"tsi":      VerifyConsumer(vecGenesisArr(), vecLease, sid, 3, vecNotAfter, vecEnvelope, []byte("swapped-tsi"), consumer, sig),
	}
	for field, ok := range cases {
		if ok {
			t.Errorf("signature verified after %s changed", field)
		}
	}
}

// A consumer signature over one TSI signature must not verify with another: a
// resent PUT with a different TSI signature is refused before it is stored.
func TestConsumerRefusesSwappedTSISignature(t *testing.T) {
	priv, consumer := consumerKey(t)
	sid := SecretID("db-password")
	realTSI := []byte("real-tsi-signature")
	sig := SignConsumer(priv, vecGenesisArr(), vecLease, sid, 3, vecNotAfter, vecEnvelope, realTSI)
	if VerifyConsumer(vecGenesisArr(), vecLease, sid, 3, vecNotAfter, vecEnvelope, []byte("forged-tsi"), consumer, sig) {
		t.Fatal("a valid PUT with a swapped TSI signature verified")
	}
}

// Only Ed25519 and Sr25519 scheme bytes verify, and the length is exact.
func TestConsumerRefusesBadSchemeAndLength(t *testing.T) {
	priv, consumer := consumerKey(t)
	sid := SecretID("db-password")
	tsi := []byte("tsi")
	sig := SignConsumer(priv, vecGenesisArr(), vecLease, sid, 3, vecNotAfter, vecEnvelope, tsi)
	bad := append([]byte{}, sig...)
	bad[0] = 2
	if VerifyConsumer(vecGenesisArr(), vecLease, sid, 3, vecNotAfter, vecEnvelope, tsi, consumer, bad) {
		t.Error("unknown scheme verified")
	}
	if VerifyConsumer(vecGenesisArr(), vecLease, sid, 3, vecNotAfter, vecEnvelope, tsi, consumer, sig[:64]) {
		t.Error("short signature verified")
	}
	if VerifyConsumer(vecGenesisArr(), vecLease, sid, 3, vecNotAfter, vecEnvelope, tsi, consumer, nil) {
		t.Error("missing signature verified")
	}
}

// The consumer domain differs from the TSI domain over the same fields.
func TestConsumerDigestDiffersFromTSIDigest(t *testing.T) {
	sid := SecretID("db-password")
	c := ConsumerDigest(vecGenesisArr(), vecLease, sid, 3, vecNotAfter, vecEnvelope, []byte("tsi"))
	tsi := SigningDigest(vecGenesisArr(), vecLease, sid, 3, vecNotAfter, vecEnvelope)
	if c == tsi {
		t.Fatal("consumer and TSI digests collide")
	}
}
