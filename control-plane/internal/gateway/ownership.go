package gateway

// Endpoint-ownership proof, ADR-069 Amendment 1 (GW1b). Local reference
// implementation for the public listener slice. Nothing here opens a listener
// or dials a route; the probe runs over a connection the caller provides.
//
// The gateway chooses the challenge: a fresh nonce, the lease, the provider's
// account, the chain genesis, the finalized block (and so the key) it read, and
// the exact address it is about to call. The responder (the Agent) signs the
// canonical message with its composite key (ADR-050). The gateway verifies with
// the key finalized at the block it chose, and only the connection that carried
// the challenge may carry the answer.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/openinfra/network/internal/challengeframe"
	"github.com/openinfra/network/internal/compositesig"
)

// ProofContext is the composite-signature domain tag. A signature made for any
// other purpose cannot verify here.
const ProofContext = "openinfra/gateway-endpoint-proof/v1"

// ErrProofRefused is returned when an answer does not prove the endpoint.
var ErrProofRefused = errors.New("endpoint ownership proof refused")

// ErrBadSignature marks an answer whose composite signature does not verify. Only this error makes the
// prober recheck a pinned key : a dial or silence does not.
var ErrBadSignature = errors.New("the answer's signature does not verify")

// Challenge is what the gateway sends and what the answer must commit to.
type Challenge struct {
	Nonce   [32]byte // fresh per probe, from crypto/rand
	Genesis [32]byte // the chain's genesis hash
	Account [32]byte // the provider's account
	// Rotations is the counter of the account's key in force at the same head. It is not part of Message: the
	// statement carries it, and the statement check uses it.
	Rotations          uint64
	Lease              uint64
	FinalizedBlock     uint64
	FinalizedBlockHash [32]byte
	Address            string // the exact host:port the gateway will call
}

// Message is the canonical byte string the Agent signs. Every field is fixed
// width or length-prefixed, so two different challenges never share bytes.
func (c Challenge) Message() []byte {
	var b bytes.Buffer
	b.Write(c.Nonce[:])
	b.Write(c.Genesis[:])
	b.Write(c.Account[:])
	var u [8]byte
	binary.BigEndian.PutUint64(u[:], c.Lease)
	b.Write(u[:])
	binary.BigEndian.PutUint64(u[:], c.FinalizedBlock)
	b.Write(u[:])
	b.Write(c.FinalizedBlockHash[:])
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(c.Address)))
	b.Write(l[:])
	b.WriteString(c.Address)
	return b.Bytes()
}

// NewChallenge returns a challenge with a fresh nonce.
func NewChallenge(genesis, account [32]byte, lease uint64, block uint64, blockHash [32]byte, address string) (Challenge, error) {
	var c Challenge
	if _, err := rand.Read(c.Nonce[:]); err != nil {
		return Challenge{}, fmt.Errorf("gateway: read nonce: %w", err)
	}
	c.Genesis, c.Account, c.Lease = genesis, account, lease
	c.FinalizedBlock, c.FinalizedBlockHash, c.Address = block, blockHash, address
	return c, nil
}

// Verify checks an answer against the key the gateway read at the challenge's
// finalized block. The key must come from that block, never from the responder.
func Verify(finalizedKey []byte, c Challenge, answer []byte) error {
	if err := compositesig.Verify(finalizedKey, ProofContext, c.Message(), answer); err != nil {
		return fmt.Errorf("%w: %w: %v", ErrProofRefused, ErrBadSignature, err)
	}
	return nil
}

// Answer is the responder's side: it signs a challenge only for its own
// address and its own leases, so the Agent cannot be made to vouch for another
// host or another lease.
//
// GP2: the responder also refuses a genesis or an account that is not its own.
// Lease ids are per chain, so without this the same key would vouch for another
// chain's lease of the same number.
//
// GP4 (wiring, not this slice): the composite public key the gateway verifies
// with comes from finalized chain state, never from the responder. The Ed25519
// half must equal the on-chain identity key, and the ML-DSA half must come from
// a trusted record.
//
// GR1: the answer covers only the host and port this Agent published for the
// challenged lease. published maps each of the Agent's leases to its host:port.
func Answer(key *compositesig.PrivateKey, published map[uint64]string, ownGenesis, ownAccount [32]byte, c Challenge) ([]byte, error) {
	if c.Genesis != ownGenesis {
		return nil, fmt.Errorf("%w: challenge names another chain's genesis", ErrProofRefused)
	}
	if c.Account != ownAccount {
		return nil, fmt.Errorf("%w: challenge names another account", ErrProofRefused)
	}
	own, ok := published[c.Lease]
	if !ok {
		return nil, fmt.Errorf("%w: lease %d is not this Agent's", ErrProofRefused, c.Lease)
	}
	if c.Address != own {
		return nil, fmt.Errorf("%w: challenge names %q, this Agent published %q for lease %d", ErrProofRefused, c.Address, own, c.Lease)
	}
	return key.Sign(ProofContext, c.Message())
}

// Transport is the gateway's identity for its challenges: the account the registry names and the
// transport key that signs each challenge (ADR-069 challenge framing, Proposed amendment; GP3b).
type Transport struct {
	Account [32]byte
	Key     ed25519.PrivateKey
}

// Probe sends the challenge over conn, signed by the gateway's transport key, and reads the
// answer on the same connection. The frame is challengeframe's: the kind byte, the account, an
// expiry, the message and the signature. The read and write are bounded by timeout; an answer is
// valid only here, so nothing is cached.
//
// GP1: the probe refuses unless the connection is to the address the challenge names, so a
// challenge cannot be relayed to a different host.
func Probe(ctx context.Context, conn net.Conn, finalizedKey []byte, c Challenge, t Transport, timeout time.Duration) error {
	if len(t.Key) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: the probe has no transport key, so its challenge could not be authenticated", ErrProofRefused)
	}
	if conn.RemoteAddr() == nil || conn.RemoteAddr().String() != c.Address {
		return fmt.Errorf("%w: connection is to %v, the challenge names %q", ErrProofRefused, conn.RemoteAddr(), c.Address)
	}
	expires := uint64(time.Now().Add(challengeframe.SignLifetime).Unix())
	raw, err := challengeframe.Encode(challengeframe.Frame{
		GatewayAccount: t.Account,
		Expires:        expires,
		Message:        c.Message(),
		Signature:      SignChallenge(t.Key, t.Account, expires, c),
	})
	if err != nil {
		return fmt.Errorf("gateway: frame the challenge: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(raw); err != nil {
		return fmt.Errorf("gateway: send challenge: %w", err)
	}
	var l [2]byte
	if _, err := io.ReadFull(conn, l[:]); err != nil {
		return fmt.Errorf("%w: no answer: %v", ErrProofRefused, err)
	}
	answer := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(conn, answer); err != nil {
		return fmt.Errorf("%w: short answer: %v", ErrProofRefused, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return Verify(finalizedKey, c, answer)
}
