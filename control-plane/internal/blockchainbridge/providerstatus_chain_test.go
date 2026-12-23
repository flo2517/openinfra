package blockchainbridge

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"
)

// The batched live-provider read against a real node (K6): one JSON-RPC batch per
// 64 keys, bounded in time, with the skipped count reported. Runs only when
// OPENINFRA_E2E_CHAIN_RPC names a node (the E2E job sets it); otherwise skipped.
func TestFinalizedLiveProvidersAgainstARealNode(t *testing.T) {
	endpoint := os.Getenv("OPENINFRA_E2E_CHAIN_RPC")
	if endpoint == "" {
		t.Skip("OPENINFRA_E2E_CHAIN_RPC is not set: the real-node read runs in the E2E job")
	}
	client, err := NewRPCClient(endpoint, &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	live, skipped, err := client.FinalizedLiveProviders(ctx)
	if err != nil {
		t.Fatalf("the batched read against the node failed: %v", err)
	}
	t.Logf("real node: %d live providers (Verified or Active), %d keys skipped as undecodable", len(live), skipped)
}
