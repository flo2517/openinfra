package providerjoin_test

// The REVOKED status against a real Postgres, where it is enforced.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/providerjoin"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type countingRegistrar struct{ calls int }

func (r *countingRegistrar) EnsureActive(context.Context, [ed25519.PublicKeySize]byte) ([]byte, []byte, uint64, error) {
	r.calls++
	return []byte{1}, []byte{2}, 1, nil
}

func TestRevokedStatusIsFinal(t *testing.T) {
	ctx, pool := newTestPool(t)
	repo := providerjoin.NewPostgresRepository(pool)
	registrar := &countingRegistrar{}
	service := providerjoin.NewService(repo, noHeartbeats{}, registrar)

	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	joined, err := join(t, ctx, service, edKey, nil, nil, false)
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	if _, err := join(t, ctx, service, edKey, nil, nil, false); err != nil {
		t.Fatalf("re-join of an active provider: %v", err)
	}

	// A registration still pending in the outbox is due for the reconciler.
	requeue := func() {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE provider_chain_registrations SET state = 'READY', next_attempt_at = NULL WHERE provider_id = $1`, joined.ProviderId); err != nil {
			t.Fatal(err)
		}
	}
	requeue()
	due, err := repo.DueChainRegistrations(ctx, 10)
	if err != nil || len(due) != 1 {
		t.Fatalf("due = %d (%v), want 1 before revocation", len(due), err)
	}

	if err := repo.RevokeProvider(ctx, joined.ProviderId); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	callsBefore := registrar.calls

	if _, err := join(t, ctx, service, edKey, nil, nil, false); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("join after revocation: code = %s (%v), want PermissionDenied", status.Code(err), err)
	}
	if _, err := repo.ActivateProvider(ctx, joined.ProviderId, providerjoin.ChainFinalization{FinalizedBlockNumber: 2}); !errors.Is(err, providerjoin.ErrProviderRevoked) {
		t.Fatalf("activate: err = %v, want ErrProviderRevoked", err)
	}
	due, err = repo.DueChainRegistrations(ctx, 10)
	if err != nil || len(due) != 0 {
		t.Fatalf("due = %d (%v), want 0 after revocation", len(due), err)
	}
	providerjoin.NewReconciler(repo, repo, registrar, providerjoin.ReconcilerConfig{}).ReconcileOnce(ctx)
	if registrar.calls != callsBefore {
		t.Fatalf("registrar calls = %d, want %d", registrar.calls, callsBefore)
	}

	identity, err := repo.ProviderIdentity(ctx, joined.ProviderId)
	if err != nil {
		t.Fatal(err)
	}
	if identity.Status != sharedv1.NodeStatus_NODE_STATUS_REVOKED {
		t.Fatalf("status = %s, want REVOKED", identity.Status)
	}
}

func newStoredCompletion(t *testing.T, ctx context.Context, service *providerjoin.Service, repo *providerjoin.PostgresRepository, publicKey ed25519.PublicKey) providerjoin.Completion {
	t.Helper()
	begin, err := service.BeginJoin(ctx, &controlplanev1.BeginJoinRequest{
		RequestId: uuid.NewString(), PublicKey: publicKey, Account: publicKey, JoinVersion: 2, ProtocolVersion: "1", AgentVersion: "0.1.0",
	})
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	challenge, err := repo.GetChallenge(ctx, begin.ChallengeId)
	if err != nil {
		t.Fatal(err)
	}
	completion, err := repo.CompleteJoin(ctx, providerjoin.Completion{
		RequestID: uuid.NewString(), RequestHash: sha256.Sum256([]byte("request")), Challenge: challenge,
		ProviderID: fmt.Sprintf("%x", sha256.Sum256(publicKey)), Capabilities: []byte{}, RegisteredAt: time.Now().UTC(),
		Status: sharedv1.NodeStatus_NODE_STATUS_PENDING,
	})
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	return completion
}

// The retry of a completed request is answered from the stored completion,
// which must follow the provider's current status.
func TestRevokedStatusRefusesAStoredCompletion(t *testing.T) {
	ctx, pool := newTestPool(t)
	repo := providerjoin.NewPostgresRepository(pool)
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := providerjoin.NewService(repo, noHeartbeats{}, &countingRegistrar{})
	completion := newStoredCompletion(t, ctx, service, repo, publicKey)

	retried, err := repo.CompleteJoin(ctx, completion)
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if retried.ProviderID != completion.ProviderID {
		t.Fatal("retry returned another provider")
	}
	if err := repo.RevokeProvider(ctx, completion.ProviderID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := repo.CompleteJoin(ctx, completion); !errors.Is(err, providerjoin.ErrProviderRevoked) {
		t.Fatalf("retry after revocation: err = %v, want ErrProviderRevoked", err)
	}
}
