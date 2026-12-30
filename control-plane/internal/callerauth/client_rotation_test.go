package callerauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"testing"
	"time"
)

func newKey(t *testing.T) (ed25519.PrivateKey, [32]byte) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var pub [32]byte
	copy(pub[:], priv.Public().(ed25519.PublicKey))
	return priv, pub
}

// requestFrom rebuilds the request the node reads from the headers, so the test checks the node's own verifier.
func requestFrom(t *testing.T, h map[string]string, frame []byte) Request {
	t.Helper()
	var req Request
	acct, _ := hex.DecodeString(h[HeaderAccount])
	copy(req.Account[:], acct)
	prov, _ := hex.DecodeString(h[HeaderProvider])
	copy(req.Provider[:], prov)
	nonce, _ := hex.DecodeString(h[HeaderNonce])
	copy(req.Nonce[:], nonce)
	req.LeaseID, _ = strconv.ParseUint(h[HeaderLeaseID], 10, 64)
	req.ExpiresAt, _ = strconv.ParseUint(h[HeaderExpiresAt], 10, 64)
	req.Signature, _ = hex.DecodeString(h[HeaderSignature])
	req.Method = "/openinfra.queue.v1.QueueNodeService/Ack"
	req.BodyHash = sha256.Sum256(frame)
	return req
}

// Without a rotation the account header is the signing key, and the node's check passes under it.
func TestNoRotationKeepsTheAccountAsTheKey(t *testing.T) {
	key, pub := newKey(t)
	var genesis, provider [32]byte
	genesis[0], provider[0] = 1, 2
	frame := []byte("body")
	h, err := SignedHeadersFor(key, pub, pub, genesis, provider, "/openinfra.queue.v1.QueueNodeService/Ack", 7, time.Minute, time.Now(), frame)
	if err != nil {
		t.Fatal(err)
	}
	if h[HeaderAccount] != hex.EncodeToString(pub[:]) {
		t.Fatal("with no rotation the account header is the signing key")
	}
	if err := VerifyUnder(requestFrom(t, h, frame), genesis, frame, pub); err != nil {
		t.Fatalf("an unrotated call must pass under its own key: %v", err)
	}
}

// After a rotation the account header is the lease's account, and the call is signed by the key in force for it.
// The node's check passes under that key, and fails under any other.
func TestRotatedAccountSignsWithTheKeyInForce(t *testing.T) {
	_, account := newKey(t)
	newPriv, newKeyPub := newKey(t)
	var genesis, provider [32]byte
	genesis[0], provider[0] = 1, 2
	frame := []byte("body")
	h, err := SignedHeadersFor(newPriv, account, newKeyPub, genesis, provider, "/openinfra.queue.v1.QueueNodeService/Ack", 7, time.Minute, time.Now(), frame)
	if err != nil {
		t.Fatal(err)
	}
	if h[HeaderAccount] != hex.EncodeToString(account[:]) {
		t.Fatal("after a rotation the header names the lease's account")
	}
	if err := VerifyUnder(requestFrom(t, h, frame), genesis, frame, newKeyPub); err != nil {
		t.Fatalf("the rotated call must pass under the key in force: %v", err)
	}
}

// A retired key is refused on the client, before anything is sent.
func TestRetiredKeyIsRefusedBeforeSending(t *testing.T) {
	oldPriv, _ := newKey(t)
	_, account := newKey(t)
	_, inForce := newKey(t)
	var genesis, provider [32]byte
	_, err := SignedHeadersFor(oldPriv, account, inForce, genesis, provider, "/m", 7, time.Minute, time.Now(), []byte("b"))
	if !errors.Is(err, ErrKeyNotInForce) {
		t.Fatalf("a retired key must be refused, got %v", err)
	}
}

// Someone else's account with their own valid key is refused: the key is not the one in force for the account named.
func TestOtherAccountWithItsOwnKeyIsRefused(t *testing.T) {
	ownPriv, _ := newKey(t)
	_, victim := newKey(t)
	_, victimKey := newKey(t)
	var genesis, provider [32]byte
	_, err := SignedHeadersFor(ownPriv, victim, victimKey, genesis, provider, "/m", 7, time.Minute, time.Now(), []byte("b"))
	if !errors.Is(err, ErrKeyNotInForce) {
		t.Fatalf("a valid key of another account must not sign for the victim's account, got %v", err)
	}
}
