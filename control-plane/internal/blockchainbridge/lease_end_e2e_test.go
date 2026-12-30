//go:build e2e

package blockchainbridge

// Ends a lease early for tests/e2e/suites/95-object-storage.sh: the provider
// activates it and its consumer completes it. It is a test because no
// command signs for a chosen provider.

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// activateLeaseCall is pallet-lease's activate_lease, which its provider signs.
const activateLeaseCall = 3

// TestE2EEndLease ends lease E2E_LEASE: the provider of the 32-byte seed file
// E2E_PROVIDER_SEED activates it, then its consumer, whose PKCS#8 key is
// E2E_BRIDGE_KEY, completes it.
func TestE2EEndLease(t *testing.T) {
	need := func(name string) string {
		value := os.Getenv(name)
		if value == "" {
			t.Fatalf("%s is not set", name)
		}
		return value
	}
	rpc, err := NewRPCClient(need("E2E_CHAIN"), &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := strconv.ParseUint(need("E2E_LEASE"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := os.ReadFile(need("E2E_PROVIDER_SEED"))
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("E2E_PROVIDER_SEED: %d bytes, %v", len(seed), err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "provider.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	provider, err := NewRegistrarFromPKCS8File(rpc, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := NewRegistrarFromPKCS8File(rpc, need("E2E_BRIDGE_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	version, err := rpc.RuntimeVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	genesisHex, err := rpc.BlockHash(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := fixedHash(genesisHex)
	if err != nil {
		t.Fatal(err)
	}
	// The provider's Agent signs on the same account: a submission that lost
	// the race for a nonce is made again.
	var resourceHash [32]byte
	for attempt := 0; ; attempt++ {
		found, ok, err := provider.finalizedLease(ctx, lease)
		if err != nil || !ok {
			t.Fatalf("lease %d: %v", lease, err)
		}
		if found.State == leaseStateActive {
			resourceHash = found.ResourceHash
			break
		}
		if attempt%20 == 0 {
			nonce, err := provider.finalizedAccountNonce(ctx)
			if err != nil {
				t.Fatal(err)
			}
			call := binary.LittleEndian.AppendUint64([]byte{leasePalletIndex, activateLeaseCall}, lease)
			if _, err := provider.submitSigned(ctx, call, nonce, version, genesis); err != nil {
				t.Log(err)
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("lease %d was not activated", lease)
		case <-time.After(time.Second):
		}
	}
	if _, err := bridge.EnsureLeaseCompleted(ctx, lease, resourceHash); err != nil {
		t.Fatal(err)
	}
}
