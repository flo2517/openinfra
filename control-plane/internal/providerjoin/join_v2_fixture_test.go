package providerjoin

import (
	"context"
	"sync"

	"github.com/openinfra/network/internal/blockchainbridge"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
)

// testChainGenesis is the genesis every join test signs for.
var testChainGenesis = [32]byte{0x67, 0x65, 0x6e, 0x65, 0x73, 0x69, 0x73, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
	0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19}

// fixedJoinChain answers every join read with one fixed state.
type fixedJoinChain struct {
	state blockchainbridge.JoinChainState
	err   error
}

func (c *fixedJoinChain) FinalizedJoinState(_ context.Context, _, _ [32]byte) (blockchainbridge.JoinChainState, error) {
	return c.state, c.err
}

// newJoinTestService is NewService configured for joins: the test genesis, and a chain that holds every account
// unrotated at block 7.
func newJoinTestService(repository Repository, heartbeats HeartbeatStore, registrar ProviderRegistrar) *Service {
	service := NewService(repository, heartbeats, registrar)
	service.SetChainGenesis(testChainGenesis)
	service.SetJoinChain(&fixedJoinChain{state: blockchainbridge.JoinChainState{Block: 7}})
	service.SetCertificateAuthority(joinFixtureCA())
	return service
}

// joinSigned is the message a join signs for an unrotated account: its key is its account.
func joinSigned(begin *controlplanev1.BeginJoinResponse, publicKey, composite []byte, endpoint string, tlsKey []byte) []byte {
	return JoinMessage(testChainGenesis, Challenge{
		Nonce: begin.ChallengeNonce, Account: publicKey, PublicKey: publicKey, JoinVersion: joinVersion,
		CompositePublicKey: composite, AgentEndpoint: endpoint,
	}, tlsKey)
}

// beginComposites holds the composite key each test join announced at BeginJoin, by challenge id, so the signed bytes
// of a test join can name it.
var beginComposites sync.Map
