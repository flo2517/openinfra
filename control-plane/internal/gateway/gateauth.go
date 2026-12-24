package gateway

import (
	"crypto/ed25519"
	"errors"

	"github.com/openinfra/network/internal/challengeframe"
)

// ErrChallengeUnauthenticated is returned when a challenge is not signed by the gateway whose
// account it names, with the transport key and expiry it carries (GP3b, ADR-069 challenge framing, Proposed amendment).
var ErrChallengeUnauthenticated = errors.New("challenge not authenticated by the gateway")

// ChallengeAuthMessage is the byte string the gateway signs over a challenge: the domain, the
// gateway's account and transport key, the expiry, then the whole challenge message. The format
// is challengeframe.AuthMessage, shared with the relay and the Agent.
func ChallengeAuthMessage(gatewayAccount [32]byte, transportKey []byte, expires uint64, c Challenge) []byte {
	return challengeframe.AuthMessage(gatewayAccount, transportKey, expires, c.Message())
}

// SignChallenge is what a registered gateway does before it sends a challenge.
func SignChallenge(transportKey ed25519.PrivateKey, gatewayAccount [32]byte, expires uint64, c Challenge) []byte {
	pub := transportKey.Public().(ed25519.PublicKey)
	return ed25519.Sign(transportKey, ChallengeAuthMessage(gatewayAccount, pub, expires, c))
}

// VerifyChallengeAuth checks the signature against the transport key that the registry holds for
// the gateway's account, read from finalized state.
func VerifyChallengeAuth(transportKey []byte, gatewayAccount [32]byte, expires uint64, c Challenge, sig []byte) error {
	if len(transportKey) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return ErrChallengeUnauthenticated
	}
	if !ed25519.Verify(transportKey, ChallengeAuthMessage(gatewayAccount, transportKey, expires, c), sig) {
		return ErrChallengeUnauthenticated
	}
	return nil
}
