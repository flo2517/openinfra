package gatewaychain

import (
	"context"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
)

type fakeChain struct {
	facts blockchainbridge.LeaseFacts
	found bool
	err   error
}

func (f fakeChain) FinalizedLeaseFacts(context.Context, uint64) (blockchainbridge.LeaseFacts, bool, error) {
	return f.facts, f.found, f.err
}

func TestAnActiveLeaseCarriesItsConsumerButNoEndpoint(t *testing.T) {
	l := Leases{Chain: fakeChain{facts: blockchainbridge.LeaseFacts{Active: true, Consumer: [32]byte{4}}, found: true}}
	got, found, err := l.LeaseFacts(context.Background(), 7)
	if err != nil || !found || !got.Active || got.Consumer != [32]byte{4} {
		t.Fatalf("facts = %+v, %v, %v", got, found, err)
	}
	if got.Published != "" {
		t.Fatal("no endpoint may be invented before the gateway pallet publishes one")
	}
}

func TestAChainErrorReachesTheCallerAsAnError(t *testing.T) {
	l := Leases{Chain: fakeChain{err: errors.New("node down")}}
	if _, _, err := l.LeaseFacts(context.Background(), 7); err == nil {
		t.Fatal("an unreadable lease must be an error, never a closed-but-found answer")
	}
}

func TestAnUnknownLeaseIsNotFound(t *testing.T) {
	l := Leases{Chain: fakeChain{found: false}}
	if _, found, err := l.LeaseFacts(context.Background(), 7); err != nil || found {
		t.Fatalf("found = %v, err = %v; want not found and no error", found, err)
	}
}
