package providerjoin_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/openinfra/network/internal/agentmanager"
	"github.com/openinfra/network/internal/providerjoin"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
)

// A rotated, active provider is listed for scheduling with its account and its key in force kept apart: the account
// is the chain account, the key in force is the one it signs with now.
func TestAListingOfARotatedProviderCarriesItsAccountAndKeyInForce(t *testing.T) {
	ctx, pool := newTestPool(t)
	repo := providerjoin.NewPostgresRepository(pool)
	service := newExternalJoinService(repo, noHeartbeats{}, okRegistrar{})
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	account := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	joined, err := join(t, ctx, service, ed25519.NewKeyFromSeed(seed), nil, nil, false)
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	next := make([]byte, ed25519.PublicKeySize)
	if _, err := rand.Read(next); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE providers SET present_public_key = $1, status = $2 WHERE provider_id = $3`,
		next, int16(sharedv1.NodeStatus_NODE_STATUS_ACTIVE), joined.ProviderId); err != nil {
		t.Fatal(err)
	}
	listed, err := agentmanager.NewPostgresRegistry(pool).ListActive(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var found *agentmanager.RegisteredProvider
	for i := range listed {
		if listed[i].ProviderID == joined.ProviderId {
			found = &listed[i]
		}
	}
	if found == nil {
		t.Fatal("a rotated, active provider is not listed for scheduling")
	}
	if string(found.Account) != string(account) {
		t.Fatal("the listed account of a rotated provider is not its account")
	}
	if string(found.PublicKey) != string(next) {
		t.Fatal("the listed key in force of a rotated provider is not its present key")
	}
}
