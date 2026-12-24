// Package queuereplica holds the replica certificate of ADR-084 (amendment 1): the
// provider's identity signs, once and offline, a certificate that binds a queue
// node's own Ed25519 key to its chain. A producer verifies the certificate against
// the provider's current key in the finalized registry, and then verifies each
// confirmation with the node's key. A reply with no valid certificate never votes.
package queuereplica

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Purpose is the only purpose a replica certificate may carry.
const Purpose = "queue replica"

// MaxValidity is the longest a certificate may be valid from its issue time. A short
// default limits what a stolen node key can do before the provider rotates (QG28).
const MaxValidity = 7 * 24 * time.Hour

const certDomain = "openinfra-queue-replica-cert-v1"

// Certificate binds a queue node's key to one chain and one provider.
type Certificate struct {
	Genesis   [32]byte
	Provider  [32]byte
	NodeKey   [32]byte
	Purpose   string
	IssuedAt  uint64 // unix seconds
	NotAfter  uint64 // unix seconds
	Signature [64]byte
}

// Message is the exact bytes the provider signs: domain || genesis || provider ||
// node key || purpose (u8 length, then bytes) || issued_at || not_after.
func Message(c Certificate) []byte {
	msg := make([]byte, 0, len(certDomain)+32*3+1+len(c.Purpose)+16)
	msg = append(msg, certDomain...)
	msg = append(msg, c.Genesis[:]...)
	msg = append(msg, c.Provider[:]...)
	msg = append(msg, c.NodeKey[:]...)
	msg = append(msg, byte(len(c.Purpose)))
	msg = append(msg, c.Purpose...)
	msg = binary.BigEndian.AppendUint64(msg, c.IssuedAt)
	msg = binary.BigEndian.AppendUint64(msg, c.NotAfter)
	return msg
}

// ErrInvalid is returned for any certificate that must not be trusted.
var ErrInvalid = errors.New("queuereplica: certificate refused")

// Verify checks a certificate against the chain's genesis, the expected provider,
// and the provider's current key from the finalized registry. now is the producer's
// clock.
func Verify(c Certificate, genesis, provider, providerKey [32]byte, now time.Time) error {
	switch {
	case c.Genesis != genesis:
		return fmt.Errorf("%w: another chain", ErrInvalid)
	case c.Provider != provider:
		return fmt.Errorf("%w: another provider", ErrInvalid)
	case c.Purpose != Purpose:
		return fmt.Errorf("%w: purpose %q", ErrInvalid, c.Purpose)
	case c.NotAfter <= c.IssuedAt:
		return fmt.Errorf("%w: not_after is not after issued_at", ErrInvalid)
	// Whole seconds in uint64: a multiplication into time.Duration wraps (QG24).
	case c.NotAfter-c.IssuedAt > uint64(MaxValidity/time.Second):
		return fmt.Errorf("%w: valid for more than %s", ErrInvalid, MaxValidity)
	case now.Unix() < int64(c.IssuedAt):
		return fmt.Errorf("%w: not yet issued", ErrInvalid)
	case now.Unix() >= int64(c.NotAfter):
		return fmt.Errorf("%w: expired", ErrInvalid)
	}
	if !ed25519.Verify(ed25519.PublicKey(providerKey[:]), Message(c), c.Signature[:]) {
		return fmt.Errorf("%w: signature does not verify under the provider's current key", ErrInvalid)
	}
	return nil
}
