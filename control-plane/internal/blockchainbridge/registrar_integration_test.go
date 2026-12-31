package blockchainbridge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"
)

// localNodeRegistrar builds the Registrar the OPENINFRA_TEST_SUBSTRATE_*
// env vars point at, or skips the test when no local Substrate environment
// is configured.
func localNodeRegistrar(t *testing.T) *Registrar {
	t.Helper()
	endpoint := os.Getenv("OPENINFRA_TEST_SUBSTRATE_RPC_URL")
	keyFile := os.Getenv("OPENINFRA_TEST_SUBSTRATE_SIGNER_KEY_FILE")
	if endpoint == "" || keyFile == "" {
		t.Skip("local Substrate integration environment is not configured")
	}
	rpc, err := NewRPCClient(endpoint, &http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("configure RPC: %v", err)
	}
	registrar, err := NewRegistrarFromPKCS8File(rpc, keyFile)
	if err != nil {
		t.Fatalf("configure registrar: %v", err)
	}
	return registrar
}

func freshTestProvider(t *testing.T) [ed25519.PublicKeySize]byte {
	t.Helper()
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate provider: %v", err)
	}
	var provider [ed25519.PublicKeySize]byte
	copy(provider[:], publicKey)
	return provider
}

// TestRegistrarAgainstLocalNode pins the READ-ONLY EnsureActive contract
// against a real runtime (ADR-049 Amendment 3): a fresh provider has no
// registration, so EnsureActive reports ErrRegistrationSelfService and -- the
// point of the test -- registers nothing, verifies nothing and signs nothing:
// the provider's record stays absent from finalized storage. (Skipped unless
// OPENINFRA_TEST_SUBSTRATE_RPC_URL and ..._SIGNER_KEY_FILE point at a node.)
func TestRegistrarAgainstLocalNode(t *testing.T) {
	registrar := localNodeRegistrar(t)
	provider := freshTestProvider(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	_, _, _, err := registrar.EnsureActive(ctx, provider)
	if !errors.Is(err, ErrRegistrationSelfService) {
		t.Fatalf("expected ErrRegistrationSelfService for a fresh unregistered provider, got %v", err)
	}
	// Give a (wrongly) submitted extrinsic time to be included and finalized,
	// then require the record is still absent.
	time.Sleep(15 * time.Second)
	_, found, _, _, err := registrar.finalizedProvider(ctx, provider)
	if err != nil {
		t.Fatalf("read finalized provider record: %v", err)
	}
	if found {
		t.Fatal("the provider record exists: EnsureActive must never register or verify a provider")
	}
}

// TestRegistrarLeaseLifecycleAgainstLocalNode exercises the lease half of
// the registrar (EnsureLeaseCreated/WaitLeaseActive/EnsureLeaseCompleted) against a real
// node. It stays skipped until a bonded (Active) provider exists: pallet-
// lease's create_lease gates on ProviderLookup::is_lease_eligible, and a
// provider can only become Active with a bond that no production code path
// places yet (ADR-036 §1's self-service bonding is the open architectural
// question behind the Provider Join dev-stack bug). Until then this test
// documents the dependency instead of submitting extrinsics that cannot
// succeed.
//
// What the E2E suites exercise on a real chain, as of this writing (checked by
// reading the suites, not by running them):
//   - EnsureLeaseCreated (orchestrator worker.go, processItem): only with
//     on-chain scheduling on; suites 15, 60 and 90 require the flag.
//   - WaitLeaseActive (orchestrator worker.go): the provider's own activate_lease;
//     suites 70 and 113 cover it.
//   - EnsureLeaseCompleted (orchestrator worker.go) and EndStoppedLease
//     (leaseend.go, called by the lease janitor): no suite asserts the
//     Control Plane's completion on chain; see the issue opened for it. Suite 70
//     row 1 covers the tenant's own signed request_completion, which is a
//     different call.
func TestRegistrarLeaseLifecycleAgainstLocalNode(t *testing.T) {
	t.Skip("lease lifecycle requires an Active provider; activation is bond-gated (ADR-036 §1) and no production bonding path exists yet")
	registrar := localNodeRegistrar(t)
	provider := freshTestProvider(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, _, _, err := registrar.EnsureActive(ctx, provider); err != nil {
		t.Fatalf("activate provider: %v", err)
	}
	leaseID := uint64(time.Now().UnixNano())
	resourceHash := [32]byte{9, 8, 7}
	lease, err := registrar.EnsureLeaseCreated(ctx, leaseID, provider, resourceHash, 100)
	if err != nil {
		t.Fatalf("create lease: %v", err)
	}
	if lease.State != leaseStateCreated || lease.LeaseID != leaseID {
		t.Fatalf("unexpected lease: %+v", lease)
	}
	// Activation is the provider's own signed activate_lease (ADR-045
	// Amendment 2); once the Agent has submitted it, WaitLeaseActive sees it.
	lease, err = registrar.WaitLeaseActive(ctx, leaseID, provider, resourceHash, 100)
	if err != nil {
		t.Fatalf("wait for the provider's activation: %v", err)
	}
	if lease.State != leaseStateActive || lease.LeaseID != leaseID {
		t.Fatalf("unexpected lease: %+v", lease)
	}
	completed, err := registrar.EnsureLeaseCompleted(ctx, leaseID, resourceHash)
	if err != nil {
		t.Fatalf("complete lease: %v", err)
	}
	if completed.State != leaseStateCompleted || completed.LeaseID != leaseID {
		t.Fatalf("unexpected completed lease: %+v", completed)
	}
	idempotent, err := registrar.EnsureLeaseCompleted(ctx, leaseID, resourceHash)
	if err != nil {
		t.Fatalf("repeat completed lease: %v", err)
	}
	if idempotent.State != leaseStateCompleted || idempotent.LeaseID != leaseID {
		t.Fatalf("unexpected repeated completion result: %+v", idempotent)
	}
}
