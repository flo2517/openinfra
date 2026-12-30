package orchestrator

import (
	"bytes"
	"context"
	"testing"

	"github.com/openinfra/network/internal/agentmanager"
)

// The chain account of a lease is the provider's account, never the key in force: the two differ after a rotation.
func TestTheChainAccountOfARotatedProviderIsItsAccount(t *testing.T) {
	account := bytes.Repeat([]byte{0xA1}, 32)
	present := bytes.Repeat([]byte{0xB2}, 32)
	provider := agentmanager.SchedulableProvider{RegisteredProvider: agentmanager.RegisteredProvider{
		ProviderID: "rotated", AgentEndpoint: "https://agent:50052", Account: account, PublicKey: present,
	}}
	worker := &Worker{directory: staticDirectory{provider}}
	key, err := worker.providerKey(context.Background(), "rotated")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key[:], account) {
		t.Fatalf("the chain account of a rotated provider is %x, want its account %x", key[:4], account[:4])
	}
}
