package providerjoin_test

// ADR-045 Amendment 9 §1 against a real Postgres: a rotated provider is refused by every reader of its key in
// force, and with an age limit a provider the chain was never read for is refused.

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/openinfra/network/internal/keyinforce"
	"github.com/openinfra/network/internal/providerjoin"
)

func TestARotatedProviderIsRefusedAtTheRepository(t *testing.T) {
	ctx, pool := newTestPool(t)
	repo := providerjoin.NewPostgresRepository(pool)
	service := newExternalJoinService(repo, noHeartbeats{}, okRegistrar{})
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	joined, err := join(t, ctx, service, ed25519.NewKeyFromSeed(seed), nil, nil, false)
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	if _, err := repo.ProviderIdentity(ctx, joined.ProviderId); err != nil {
		t.Fatalf("an unrotated provider is refused: %v", err)
	}

	next := make([]byte, ed25519.PublicKeySize)
	if _, err := rand.Read(next); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE providers SET present_public_key = $1 WHERE provider_id = $2`, next, joined.ProviderId); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.ProviderIdentity(ctx, joined.ProviderId); !errors.Is(err, providerjoin.ErrKeyNotInForce) {
		t.Fatalf("a rotated provider: %v, want ErrKeyNotInForce", err)
	}
}

// A join stores the read it made, so a new provider is fresh at once (RA47). A read older than the age is refused.
func TestAJoinIsFreshAndAnOldReadIsRefused(t *testing.T) {
	ctx, pool := newTestPool(t)
	repo := providerjoin.NewPostgresRepository(pool)
	service := newExternalJoinService(repo, noHeartbeats{}, okRegistrar{})
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	joined, err := join(t, ctx, service, ed25519.NewKeyFromSeed(seed), nil, nil, false)
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	keyinforce.SetMaxAge(time.Minute)
	t.Cleanup(func() { keyinforce.SetMaxAge(0) })
	if _, err := repo.ProviderIdentity(ctx, joined.ProviderId); err != nil {
		t.Fatalf("a fresh join: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE providers SET key_checked_at = now() - interval '1 hour' WHERE provider_id = $1`, joined.ProviderId); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.ProviderIdentity(ctx, joined.ProviderId); !errors.Is(err, providerjoin.ErrKeyReadStale) {
		t.Fatalf("an hour-old read: %v, want ErrKeyReadStale", err)
	}
}
