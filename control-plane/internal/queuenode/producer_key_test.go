package queuenode

import (
	"errors"
	"testing"

	"google.golang.org/grpc/codes"

	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// QG234: an append from a producer whose classic key is no longer in force is refused at once, without waiting
// for the policy to change.
func TestQG234RetiredProducerKeyIsRefused(t *testing.T) {
	f := newFixture(t)
	f.retired = map[[32]byte]bool{}
	classic := classicOf(t, f)
	f.retired[classic] = true
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.PermissionDenied, "append from a producer whose key is no longer in force")
}

// QG234: a current key is accepted; the check changes nothing for a producer that has not rotated.
func TestQG234CurrentProducerKeyIsAccepted(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	if err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7); err != nil {
		t.Fatalf("a current producer key must be accepted: %v", err)
	}
}

// QG234: a chain that cannot be read refuses the append as unavailable, not as accepted.
func TestQG234UnreadableKeyChainRefusesAsUnavailable(t *testing.T) {
	f := newFixture(t)
	f.keyErr = errors.New("chain down")
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.Unavailable, "append while the key cannot be checked")
}

// classicOf is the Ed25519 part of the fixture's producer key: the first 32 bytes of its composite public key.
func classicOf(t *testing.T, f *fixture) [32]byte {
	t.Helper()
	var k [32]byte
	copy(k[:], f.producer.PublicKey()[:32])
	return k
}
