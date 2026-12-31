package main

import (
	"testing"
	"time"
)

// The validator's chain client must have a timeout. Without one, a connection
// that never answers blocks the validator loop's chain call indefinitely.
func TestChainRPCClientHasATimeout(t *testing.T) {
	client := chainRPCHTTPClient()
	if client.Timeout <= 0 {
		t.Fatal("the validator's RPC client has no timeout")
	}
	if client.Timeout > 30*time.Second {
		t.Fatalf("the validator's RPC timeout is %v; keep it at or below 30s", client.Timeout)
	}
}
