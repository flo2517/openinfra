package providerjoin_test

// ADR-050 stage 1 against a real Postgres: the composite key is stored with
// the provider, cannot be swapped by a later join, and survives a legacy
// (Ed25519-only) re-join.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/providerjoin"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type okRegistrar struct{}

func (okRegistrar) EnsureActive(context.Context, [ed25519.PublicKeySize]byte) ([]byte, []byte, uint64, error) {
	return nil, nil, 1, nil
}

type noHeartbeats struct{}

func (noHeartbeats) Accept(context.Context, string, string, uint64, [32]byte, []byte, time.Duration) error {
	return nil
}

func join(t *testing.T, ctx context.Context, service *providerjoin.Service, edKey ed25519.PrivateKey, composite *compositesig.PrivateKey, compositePub []byte, sign bool) (*controlplanev1.CompleteJoinResponse, error) {
	t.Helper()
	begin, err := service.BeginJoin(ctx, &controlplanev1.BeginJoinRequest{
		RequestId:          uuid.NewString(),
		PublicKey:          edKey.Public().(ed25519.PublicKey),
		Account:            edKey.Public().(ed25519.PublicKey),
		JoinVersion:        2,
		ProtocolVersion:    "1",
		AgentVersion:       "0.1.0",
		CompositePublicKey: compositePub,
	})
	if err != nil {
		return nil, err
	}
	msg := providerjoin.JoinMessage(externalChainGenesis, providerjoin.Challenge{
		Nonce: begin.ChallengeNonce, Account: edKey.Public().(ed25519.PublicKey), PublicKey: edKey.Public().(ed25519.PublicKey),
		JoinVersion: 2, CompositePublicKey: compositePub,
	}, externalTLSKey)
	request := &controlplanev1.CompleteJoinRequest{
		RequestId:          uuid.NewString(),
		ChallengeId:        begin.ChallengeId,
		ChallengeSignature: ed25519.Sign(edKey, msg),
		TlsPublicKey:       externalTLSKey,
		Capabilities:       &sharedv1.ResourceCapability{CpuTotal: 8, RamTotalMb: 16_384},
	}
	if sign {
		request.CompositeSignature, err = composite.Sign(providerjoin.JoinCompositeContext, msg)
		if err != nil {
			t.Fatal(err)
		}
	}
	return service.CompleteJoin(ctx, request)
}

func storedComposite(t *testing.T, ctx context.Context, repo *providerjoin.PostgresRepository, providerID string) []byte {
	t.Helper()
	identity, err := repo.ProviderIdentity(ctx, providerID)
	if err != nil {
		t.Fatal(err)
	}
	return identity.CompositePublicKey
}

func TestCompositeKeyIsStoredPinnedAndSurvivesLegacyRejoin(t *testing.T) {
	ctx, pool := newTestPool(t)
	repo := providerjoin.NewPostgresRepository(pool)
	service := newExternalJoinService(repo, noHeartbeats{}, okRegistrar{})

	seed := make([]byte, compositesig.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	edKey := ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize])
	composite, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}

	// 1. A legacy join registers no composite key.
	legacy, err := join(t, ctx, service, edKey, nil, nil, false)
	if err != nil {
		t.Fatalf("legacy join: %v", err)
	}
	if got := storedComposite(t, ctx, repo, legacy.ProviderId); len(got) != 0 {
		t.Fatalf("legacy join stored a composite key (%d bytes)", len(got))
	}

	// 2. The upgraded Agent re-joins with the composite key: same provider,
	// key now registered.
	upgraded, err := join(t, ctx, service, edKey, composite, composite.PublicKey(), true)
	if err != nil {
		t.Fatalf("composite join: %v", err)
	}
	if upgraded.ProviderId != legacy.ProviderId {
		t.Fatal("upgrading to a composite identity must not change the provider id")
	}
	if got := storedComposite(t, ctx, repo, upgraded.ProviderId); string(got) != string(composite.PublicKey()) {
		t.Fatal("composite key was not stored")
	}

	// 3. An Agent rollback (legacy re-join) keeps the registered key.
	if _, err := join(t, ctx, service, edKey, nil, nil, false); err != nil {
		t.Fatalf("legacy re-join: %v", err)
	}
	if got := storedComposite(t, ctx, repo, upgraded.ProviderId); string(got) != string(composite.PublicKey()) {
		t.Fatal("a legacy re-join erased the registered composite key")
	}

	// 4. A different ML-DSA half under the same Ed25519 identity is refused:
	// that is a rotation (ADR-049), not a join. Signing proves possession of
	// the new composite key, so only the pin can refuse it.
	otherSeed := append(append([]byte(nil), seed[:ed25519.SeedSize]...), make([]byte, 32)...)
	if _, err := rand.Read(otherSeed[ed25519.SeedSize:]); err != nil {
		t.Fatal(err)
	}
	swapped, err := compositesig.NewPrivateKey(compositesig.Composite65, otherSeed)
	if err != nil {
		t.Fatal(err)
	}
	_, err = join(t, ctx, service, edKey, swapped, swapped.PublicKey(), true)
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("swapping the composite key: code = %s (%v), want FailedPrecondition", status.Code(err), err)
	}
	if got := storedComposite(t, ctx, repo, upgraded.ProviderId); string(got) != string(composite.PublicKey()) {
		t.Fatal("the pinned composite key changed")
	}
}

// The schema itself refuses a composite key whose Ed25519 half is not the
// provider's identity, whatever the application layer does.
func TestSchemaRefusesACompositeKeyForAnotherIdentity(t *testing.T) {
	ctx, pool := newTestPool(t)
	_, err := pool.Exec(ctx, `
		INSERT INTO providers (provider_id, public_key, protocol_version, agent_version, agent_endpoint, capabilities, status, registered_at, composite_public_key)
		VALUES ('p', $1, '1', '0.1.0', '', '{}', 0, now(), $2)`,
		make([]byte, 32), append(append([]byte(nil), 1), make([]byte, 1983)...))
	if err == nil {
		t.Fatal("schema accepted a composite key whose first 32 bytes are not the identity key")
	}
}
