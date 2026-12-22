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

// TestRegistrarAgainstLocalNode pins the post-ADR-036 activation contract
// against a real runtime: a fresh provider has no self-service bond, so
// EnsureActive must refuse the Verified -> Active transition with the typed
// ErrActivationBondRequired -- instead of submitting a set_status(Active)
// extrinsic the runtime can only reject (InsufficientBondForActive) and then
// waiting for a finality that can never arrive, which is what broke Provider
// Join on a fresh stack -- while still submitting the prerequisite steps so
// the provider exists on-chain, Verified, ready for the bond_stake that
// follows.
//
// History: before this contract was pinned, this test asserted that
// EnsureActive activated a fresh provider end-to-end. That assertion has
// been unsatisfiable against any runtime carrying ADR-036 (#191): the bond
// gate it added to Verified -> Active has no production caller (bonding is
// deliberately self-service -- ADR-036 §1 -- and the Agent's ADR-044 §2
// write set does not include bond_stake), so no join flow could ever place
// the bond the activation requires.
func TestRegistrarAgainstLocalNode(t *testing.T) {
	registrar := localNodeRegistrar(t)
	provider := freshTestProvider(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	_, _, _, err := registrar.EnsureActive(ctx, provider)
	if !errors.Is(err, ErrActivationBondRequired) {
		t.Fatalf("expected ErrActivationBondRequired for a fresh unbonded provider, got %v", err)
	}

	// The refusal must come AFTER the prerequisites: the provider exists
	// on-chain as Verified, which is what bond_stake (self-service, caller
	// already registered) requires. The prerequisite extrinsics need a few
	// blocks to be included AND finalized, so poll the finalized head.
	deadline := time.Now().Add(45 * time.Second)
	var status byte
	var found bool
	for {
		var err error
		status, found, _, _, err = registrar.finalizedProvider(ctx, provider)
		if err != nil {
			t.Fatalf("read finalized provider record: %v", err)
		}
		if found || time.Now().After(deadline) {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !found {
		t.Fatal("provider record is absent: EnsureActive must submit registration before refusing activation")
	}
	if status != statusVerified {
		t.Fatalf("provider status = %d, want Verified (%d)", status, statusVerified)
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
	completed, err := registrar.EnsureLeaseCompleted(ctx, leaseID)
	if err != nil {
		t.Fatalf("complete lease: %v", err)
	}
	if completed.State != leaseStateCompleted || completed.LeaseID != leaseID {
		t.Fatalf("unexpected completed lease: %+v", completed)
	}
	idempotent, err := registrar.EnsureLeaseCompleted(ctx, leaseID)
	if err != nil {
		t.Fatalf("repeat completed lease: %v", err)
	}
	if idempotent.State != leaseStateCompleted || idempotent.LeaseID != leaseID {
		t.Fatalf("unexpected repeated completion result: %+v", idempotent)
	}
}
