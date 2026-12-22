package gateway

import (
	"bytes"
	"crypto/ed25519"
	"errors"
)

// ChallengeAuthDomain tags the gateway's signature over a challenge. It differs
// from ProofContext, so one signature can never be read as the other.
const ChallengeAuthDomain = "openinfra/gateway-challenge-auth/v1\x00"

// ErrChallengeUnauthenticated is returned when a challenge is not signed by the
// gateway whose account it names (GP3b).
var ErrChallengeUnauthenticated = errors.New("challenge not authenticated by the gateway")

// ChallengeAuthMessage is the byte string the gateway signs: the domain tag,
// the gateway's account, then the whole canonical challenge message.
func ChallengeAuthMessage(gatewayAccount [32]byte, c Challenge) []byte {
	var b bytes.Buffer
	b.WriteString(ChallengeAuthDomain)
	b.Write(gatewayAccount[:])
	b.Write(c.Message())
	return b.Bytes()
}

// SignChallenge is what a registered gateway does before it sends a challenge.
func SignChallenge(transportKey ed25519.PrivateKey, gatewayAccount [32]byte, c Challenge) []byte {
	return ed25519.Sign(transportKey, ChallengeAuthMessage(gatewayAccount, c))
}

// VerifyChallengeAuth checks the signature against the transport key that the
// registry holds for the gateway's account, read from finalized state.
func VerifyChallengeAuth(transportKey []byte, gatewayAccount [32]byte, c Challenge, sig []byte) error {
	if len(transportKey) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return ErrChallengeUnauthenticated
	}
	if !ed25519.Verify(transportKey, ChallengeAuthMessage(gatewayAccount, c), sig) {
		return ErrChallengeUnauthenticated
	}
	return nil
}
