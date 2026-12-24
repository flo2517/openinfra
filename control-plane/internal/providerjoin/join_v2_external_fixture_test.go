package providerjoin_test

import (
	"bytes"
	"context"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/providerjoin"
)

// externalChainGenesis is the genesis the external join tests sign for.
var externalChainGenesis = [32]byte{0x67, 0x65, 0x6e, 0x65, 0x73, 0x69, 0x73, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
	0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19}

// externalTLSKey is the TLS public key the external join tests send and sign over.
var externalTLSKey = bytes.Repeat([]byte{0x6b}, 32)

// externalJoinChain holds every account unrotated at block 7.
type externalJoinChain struct{}

func (externalJoinChain) FinalizedJoinState(_ context.Context, _, _ [32]byte) (blockchainbridge.JoinChainState, error) {
	return blockchainbridge.JoinChainState{Block: 7}, nil
}

// newExternalJoinService is providerjoin.NewService configured for joins, as the test genesis and chain above.
func newExternalJoinService(repository providerjoin.Repository, heartbeats providerjoin.HeartbeatStore, registrar providerjoin.ProviderRegistrar) *providerjoin.Service {
	service := providerjoin.NewService(repository, heartbeats, registrar)
	service.SetChainGenesis(externalChainGenesis)
	service.SetJoinChain(externalJoinChain{})
	service.SetCertificateAuthority(providerjoin.ExportJoinFixtureCA())
	return service
}
