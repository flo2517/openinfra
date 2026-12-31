package providerjoin_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/providerjoin"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// stateChain answers every join read with one fixed state, which a test may change between joins.
type stateChain struct {
	state blockchainbridge.JoinChainState
}

func (c *stateChain) FinalizedJoinState(context.Context, [32]byte, [32]byte) (blockchainbridge.JoinChainState, error) {
	return c.state, nil
}

func newStateService(repo providerjoin.Repository, chain providerjoin.JoinChain) *providerjoin.Service {
	service := providerjoin.NewService(repo, noHeartbeats{}, okRegistrar{})
	service.SetCertificateAuthority(providerjoin.ExportJoinFixtureCA())
	service.SetChainGenesis(externalChainGenesis)
	service.SetJoinChain(chain)
	return service
}

func newJoinKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return public, private
}

// compositeFor is the composite key whose Ed25519 half is signing's own key: the identity a rotation or a join names.
func compositeFor(t *testing.T, signing ed25519.PrivateKey) *compositesig.PrivateKey {
	t.Helper()
	seed := append([]byte(nil), signing.Seed()...)
	tail := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(tail); err != nil {
		t.Fatal(err)
	}
	key, err := compositesig.NewPrivateKey(compositesig.Composite65, append(seed, tail...))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// joinAs runs one join of signing for account at counter rotations, with composite when it is not nil.
func joinAs(t *testing.T, ctx context.Context, service *providerjoin.Service, account ed25519.PublicKey, signing ed25519.PrivateKey, rotations uint64, composite *compositesig.PrivateKey) (*controlplanev1.CompleteJoinResponse, error) {
	t.Helper()
	signingKey := signing.Public().(ed25519.PublicKey)
	var compositePub []byte
	if composite != nil {
		compositePub = composite.PublicKey()
	}
	begin, err := service.BeginJoin(ctx, &controlplanev1.BeginJoinRequest{
		RequestId: uuid.NewString(), PublicKey: signingKey, Account: account, Rotations: rotations,
		JoinVersion: 2, ProtocolVersion: "1", AgentVersion: "0.1.0", CompositePublicKey: compositePub,
	})
	if err != nil {
		return nil, err
	}
	message := providerjoin.JoinMessage(externalChainGenesis, providerjoin.Challenge{
		Nonce: begin.ChallengeNonce, Account: account, PublicKey: signingKey, Rotations: rotations,
		JoinVersion: 2, CompositePublicKey: compositePub,
	}, externalTLSKey)
	request := &controlplanev1.CompleteJoinRequest{
		RequestId:          uuid.NewString(),
		ChallengeId:        begin.ChallengeId,
		ChallengeSignature: ed25519.Sign(signing, message),
		TlsPublicKey:       externalTLSKey,
		Capabilities:       &sharedv1.ResourceCapability{CpuTotal: 8, RamTotalMb: 16_384},
	}
	if composite != nil {
		request.CompositeSignature, err = composite.Sign(providerjoin.JoinCompositeContext, message)
		if err != nil {
			t.Fatal(err)
		}
	}
	return service.CompleteJoin(ctx, request)
}

// The row holds the account, and the key in force with its counter and the block the join read (ADR-045 Amendment 9 §1).
func TestARotatedJoinStoresTheAccountAndTheKeyInForce(t *testing.T) {
	ctx, pool := newTestPool(t)
	repo := providerjoin.NewPostgresRepository(pool)
	account, _ := newJoinKeyPair(t)
	next, nextKey := newJoinKeyPair(t)
	chain := &stateChain{state: blockchainbridge.JoinChainState{Block: 9, CurrentKey: next, Rotations: 1, KeyIdentity: account}}
	completed, err := joinAs(t, ctx, newStateService(repo, chain), account, nextKey, 1, nil)
	if err != nil {
		t.Fatalf("rotated join: %v", err)
	}
	var public, present []byte
	var rotations, block int64
	var checkedAt *time.Time
	err = pool.QueryRow(ctx, `SELECT public_key, present_public_key, key_rotations, key_in_force_block, key_checked_at
		FROM providers WHERE provider_id = $1`, completed.ProviderId).Scan(&public, &present, &rotations, &block, &checkedAt)
	if err != nil {
		t.Fatal(err)
	}
	if string(public) != string(account) || string(present) != string(next) || rotations != 1 || block != 9 || checkedAt == nil {
		t.Fatalf("stored account %x key %x counter %d block %d checked %v; want the account, the key in force, 1, 9, set", public, present, rotations, block, checkedAt)
	}
}

// A rotation leaves the account pending: its join completes only with its new composite key, and that key is final
// for the counter. A join without one is refused and stores nothing.
func TestAPendingAccountCompletesOnlyWithItsCompositeKey(t *testing.T) {
	ctx, pool := newTestPool(t)
	repo := providerjoin.NewPostgresRepository(pool)
	account, accountKey := newJoinKeyPair(t)
	chain := &stateChain{state: blockchainbridge.JoinChainState{Block: 7}}
	service := newStateService(repo, chain)
	first := compositeFor(t, accountKey)
	joined, err := joinAs(t, ctx, service, account, accountKey, 0, first)
	if err != nil {
		t.Fatalf("first registration: %v", err)
	}

	next, nextKey := newJoinKeyPair(t)
	chain.state = blockchainbridge.JoinChainState{Block: 9, CurrentKey: next, Rotations: 1, KeyIdentity: account}
	if _, err := joinAs(t, ctx, service, account, nextKey, 1, nil); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("a pending account without a composite key: code = %s (%v), want FailedPrecondition", status.Code(err), err)
	}
	var present []byte
	if err := pool.QueryRow(ctx, `SELECT present_public_key FROM providers WHERE provider_id = $1`, joined.ProviderId).Scan(&present); err != nil {
		t.Fatal(err)
	}
	if string(present) != string(account) {
		t.Fatalf("a refused join changed the key in force to %x", present)
	}

	nextComposite := compositeFor(t, nextKey)
	if _, err := joinAs(t, ctx, service, account, nextKey, 1, nextComposite); err != nil {
		t.Fatalf("pending account with its composite key: %v", err)
	}
	var stored []byte
	var pending bool
	if err := pool.QueryRow(ctx, `SELECT composite_public_key, composite_key_pending FROM providers WHERE provider_id = $1`, joined.ProviderId).Scan(&stored, &pending); err != nil {
		t.Fatal(err)
	}
	if pending || string(stored) != string(nextComposite.PublicKey()) {
		t.Fatalf("after completion: pending %v, composite %d bytes; want not pending and the new composite key", pending, len(stored))
	}

	// A second composite key at the same counter is not accepted: the first one is final until the next rotation.
	if _, err := joinAs(t, ctx, service, account, nextKey, 1, compositeFor(t, nextKey)); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("second composite at the same counter: code = %s (%v), want FailedPrecondition", status.Code(err), err)
	}
}

// A key the chain puts in force for this account while the store already holds it for another provider is a clear
// refusal, not an internal error.
func TestAJoinWhoseKeyIsHeldByAnotherProviderIsRefusedClearly(t *testing.T) {
	ctx, pool := newTestPool(t)
	repo := providerjoin.NewPostgresRepository(pool)
	other, otherKey := newJoinKeyPair(t)
	if _, err := joinAs(t, ctx, newStateService(repo, &stateChain{state: blockchainbridge.JoinChainState{Block: 7}}), other, otherKey, 0, nil); err != nil {
		t.Fatalf("other provider: %v", err)
	}
	shared, sharedKey := newJoinKeyPair(t)
	if _, err := pool.Exec(ctx, `UPDATE providers SET present_public_key = $1 WHERE public_key = $2`, []byte(shared), []byte(other)); err != nil {
		t.Fatal(err)
	}
	account, _ := newJoinKeyPair(t)
	chain := &stateChain{state: blockchainbridge.JoinChainState{Block: 9, CurrentKey: shared, Rotations: 1, KeyIdentity: account}}
	_, err := joinAs(t, ctx, newStateService(repo, chain), account, sharedKey, 1, nil)
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("key held elsewhere: code = %s (%v), want FailedPrecondition", status.Code(err), err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM providers WHERE public_key = $1`, []byte(account)).Scan(&count); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("a refused join left %d rows for the account", count)
	}
}

// Keys cost nothing, so anyone can take every place for providers that were never active. A provider registered on the
// chain still joins then, and one that is not is told to register first, in the words the Agent acts on by itself.
func TestAProviderRegisteredOnTheChainJoinsWhenEveryPlaceIsTaken(t *testing.T) {
	ctx, pool := newTestPool(t)
	if _, err := pool.Exec(ctx, `
		INSERT INTO providers (provider_id, public_key, protocol_version, agent_version, capabilities, status, registered_at)
		SELECT 'never-' || g, decode(lpad(to_hex(g), 64, '0'), 'hex'), 'v', 'v', decode('00', 'hex'), $2, now()
		FROM generate_series(1, $1::int) AS g`, providerjoin.MaxNeverActiveProviders, int16(sharedv1.NodeStatus_NODE_STATUS_PENDING)); err != nil {
		t.Fatal(err)
	}
	account, accountKey := newJoinKeyPair(t)
	chain := &stateChain{state: blockchainbridge.JoinChainState{Block: 7}}
	service := newStateService(providerjoin.NewPostgresRepository(pool), chain)
	_, err := joinAs(t, ctx, service, account, accountKey, 0, nil)
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(status.Convert(err).Message(), "own register_provider") {
		t.Fatalf("a join with every place taken: %v; want the Agent sent to its own registration", err)
	}
	chain.state.Registered = true
	if _, err := joinAs(t, ctx, service, account, accountKey, 0, nil); err != nil {
		t.Fatalf("a provider registered on the chain was refused: %v", err)
	}
}
