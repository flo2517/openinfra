package blockchainbridge

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// a node that accepts a call and never answers must not hold the caller
// forever. The Control Plane's client carries ChainRPCTimeout, and a call against a
// silent node fails within that bound.
func TestChainRPCCallFailsWhenTheNodeNeverAnswers(t *testing.T) {
	if ChainRPCTimeout <= 0 || ChainRPCTimeout > time.Minute {
		t.Fatalf("ChainRPCTimeout = %s, want a bound between 1ns and 1m", ChainRPCTimeout)
	}
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-release
	}))
	defer server.Close()
	defer close(release)

	client, err := NewRPCClient(server.URL, &http.Client{Timeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if _, err := client.Health(t.Context()); err == nil {
		t.Fatal("a silent node must fail the call")
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("the call took %s against a silent node", elapsed)
	}
}
