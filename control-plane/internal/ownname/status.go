package ownname

import (
	"encoding/binary"
	"time"
)

// StatusContext is the composite signature's context for a status request (the owner asks what
// the gateway does with one lease of one name). It differs from DeclarationContext, so a signed
// declaration cannot be replayed as a status request, or the other way round.
const StatusContext = "openinfra/own-domain-status/v1"

// StatusWindow is how far a status request's issue time may be from the gateway's clock.
const StatusWindow = 10 * time.Minute

// StatusMessage is the signed message of a status request: the name, the lease, the chain's
// genesis, this gateway's account and the issue time (unix seconds).
func StatusMessage(name string, lease uint64, genesis, gateway [32]byte, issuedAt int64) ([]byte, error) {
	if err := ValidateFullName(name); err != nil {
		return nil, err
	}
	b := append([]byte(name), 0)
	b = binary.BigEndian.AppendUint64(b, lease)
	b = append(b, genesis[:]...)
	b = append(b, gateway[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(issuedAt))
	return b, nil
}
