package providerjoin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/keyinforce"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	// maxConcurrentJoinReads bounds the finalized reads joins make at once.
	maxConcurrentJoinReads = 4
	// joinReadTimeout is the deadline of one join read, counted from the moment the read holds its slot.
	joinReadTimeout = 5 * time.Second
)

// JoinChain reads, at one finalized head, what the chain shows for a join. Only CompleteJoin calls it, after both
// signatures are verified, so an unsigned request can never cause a chain read (ADR-045 Amendment 9 §3).
type JoinChain interface {
	FinalizedJoinState(ctx context.Context, account, publicKey [32]byte) (blockchainbridge.JoinChainState, error)
}

// SetChainGenesis sets the genesis hash of the chain this Control Plane serves. Every join is signed for it, so a join
// answered for one network cannot be replayed on another.
func (s *Service) SetChainGenesis(genesis [32]byte) { s.chainGenesis = genesis }

// SetJoinChain sets the finalized-chain reader CompleteJoin uses. Without one, CompleteJoin refuses every join.
func (s *Service) SetJoinChain(chain JoinChain) { s.joinChain = chain }

// JoinMessage is the message both halves of a join sign, in this order (formats §3): the join domain, the chain genesis,
// the challenge nonce, the account, the key in force, the counter, the join version, the digest of the composite key
// (of nothing when there is none), the TLS key (zeros when there is none) and the digest of the agent endpoint. The
// composite signature signs the same bytes, under its own context, with the exporter appended when it is bound.
func JoinMessage(genesis [32]byte, challenge Challenge, tlsPublicKey []byte) []byte {
	var tls [32]byte
	copy(tls[:], tlsPublicKey)
	composite := sha256.Sum256(challenge.CompositePublicKey)
	endpoint := sha256.Sum256([]byte(challenge.AgentEndpoint))
	var fixed [12]byte
	binary.BigEndian.PutUint64(fixed[:8], challenge.Rotations)
	binary.BigEndian.PutUint32(fixed[8:], challenge.JoinVersion)
	message := make([]byte, 0, len(joinDomain)+32*6+len(fixed)+32+32)
	message = append(message, joinDomain...)
	message = append(message, genesis[:]...)
	message = append(message, challenge.Nonce...)
	message = append(message, challenge.Account...)
	message = append(message, challenge.PublicKey...)
	message = append(message, fixed[:]...)
	message = append(message, composite[:]...)
	message = append(message, tls[:]...)
	message = append(message, endpoint[:]...)
	return message
}

// checkChainJoin refuses a join the chain does not allow at this head (formats §3): the joining key must be the key in
// force of the account, the counter must be the chain's, and neither the key nor the account may belong to another
// identity or be retired. A rotated identity's account key is refused by the first rule.
func checkChainJoin(state blockchainbridge.JoinChainState, account, publicKey []byte, rotations uint64) error {
	inForce := account
	if state.CurrentKey != nil {
		inForce = state.CurrentKey
	}
	switch {
	case !bytes.Equal(inForce, publicKey):
		return status.Error(codes.FailedPrecondition, "public_key is not the key in force of this account on the chain")
	case rotations != state.Rotations:
		return status.Error(codes.FailedPrecondition, "rotations is not the counter the chain shows for this account")
	case state.KeyRetired:
		return status.Error(codes.FailedPrecondition, "public_key is a retired key")
	case state.KeyIdentity != nil && !bytes.Equal(state.KeyIdentity, account):
		return status.Error(codes.FailedPrecondition, "public_key belongs to another identity")
	case state.AccountRetired:
		return status.Error(codes.FailedPrecondition, "the account key is retired")
	case state.AccountIdentity != nil && !bytes.Equal(state.AccountIdentity, account):
		return status.Error(codes.FailedPrecondition, "the account is the key of another identity")
	}
	return nil
}

// readJoinChain makes the one finalized read a join needs. At most maxConcurrentJoinReads run at once, and each has its
// own deadline from the moment it holds a slot, so a slow node cannot hold every join up (RA46, RA53, RA62).
func (s *Service) readJoinChain(ctx context.Context, account, publicKey []byte) (blockchainbridge.JoinChainState, error) {
	if s.joinChain == nil {
		return blockchainbridge.JoinChainState{}, status.Error(codes.Unavailable, "the finalized chain is not configured: joins are not accepted")
	}
	s.joinReadsOnce.Do(func() { s.joinReads = keyinforce.NewLimiter(maxConcurrentJoinReads, joinReadTimeout) })
	var accountKey, keyKey [32]byte
	copy(accountKey[:], account)
	copy(keyKey[:], publicKey)
	var state blockchainbridge.JoinChainState
	err := s.joinReads.Run(ctx, func(readCtx context.Context) error {
		var err error
		state, err = s.joinChain.FinalizedJoinState(readCtx, accountKey, keyKey)
		return err
	})
	if err != nil {
		return blockchainbridge.JoinChainState{}, status.Error(codes.Unavailable, "the finalized chain could not be read: retry the join")
	}
	return state, nil
}
