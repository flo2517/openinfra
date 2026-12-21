package callerauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"time"
)

// Header names the Agent's gate reads (ADR-067 §7; agent-cli authz.rs).
const (
	HeaderAccount   = "x-openinfra-caller-account"
	HeaderProvider  = "x-openinfra-caller-provider"
	HeaderLeaseID   = "x-openinfra-caller-lease-id"
	HeaderNonce     = "x-openinfra-caller-nonce"
	HeaderExpiresAt = "x-openinfra-caller-expires-at"
	HeaderSignature = "x-openinfra-caller-signature"
)

// GRPCFrame returns the exact gRPC message frame for an encoded message:
// one compression flag byte, a 4-byte big-endian length, then the bytes.
// The Agent verifies the signature over this frame, so the client must send
// the same bytes.
func GRPCFrame(message []byte) []byte {
	frame := make([]byte, 5+len(message))
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(message)))
	copy(frame[5:], message)
	return frame
}

// SignedHeaders signs one call (ADR-067 §2) and returns the headers that
// carry it. frame is the gRPC frame from GRPCFrame. A fresh random nonce is
// drawn for every call, so a repeated call is a new request. The header set
// is shared by every tenant client (functions, queues), so the signing code
// exists once.
func SignedHeaders(key ed25519.PrivateKey, genesis, provider [32]byte, method string, leaseID uint64, ttl time.Duration, now time.Time, frame []byte) (map[string]string, error) {
	var account [32]byte
	copy(account[:], key.Public().(ed25519.PublicKey))
	var nonce [NonceLen]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	expires := uint64(now.Add(ttl).Unix())
	req, err := Sign(key, genesis, provider, method, leaseID, nonce, expires, frame)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		HeaderAccount:   hex.EncodeToString(account[:]),
		HeaderProvider:  hex.EncodeToString(provider[:]),
		HeaderLeaseID:   strconv.FormatUint(leaseID, 10),
		HeaderNonce:     hex.EncodeToString(nonce[:]),
		HeaderExpiresAt: strconv.FormatUint(expires, 10),
		HeaderSignature: hex.EncodeToString(req.Signature),
	}, nil
}
