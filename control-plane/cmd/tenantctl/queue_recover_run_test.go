package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc"

	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// TestMain clears the proxy variables before any test runs. gRPC reads them once, on its first dial, so a per-test
// change would come too late; without this a plaintext test dials the sandbox's proxy, not the replica.
func TestMain(m *testing.M) {
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"} {
		os.Unsetenv(k)
	}
	os.Exit(m.Run())
}

// countingQueue is a plaintext replica: it counts every question put to it.
type countingQueue struct {
	queuev1.UnimplementedQueueServiceServer
	asked *atomic.Int32
}

func (c countingQueue) HeldEntry(context.Context, *queuev1.HeldEntryRequest) (*queuev1.HeldEntryResponse, error) {
	c.asked.Add(1)
	return &queuev1.HeldEntryResponse{}, nil
}

// QG179, first half: a whole recover run where one replica off loopback is a plaintext server. The question is
// never put to it (no TLS, so no answer), and the entry stays pending on the producer.
func TestRecoverRunNeverAsksAPlaintextReplicaOffLoopback(t *testing.T) {
	f := newRecoverFixture(t)
	pendingAt(t, f.statePth, f.wallet, f.queueID, transportTo(f.reps[0], true), "order #1")

	// The genesis check reads the chain at --chain-rpc: a fake node that reports the fixture's genesis.
	chain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":"0x%x"}`, f.genesis)
	}))
	t.Cleanup(chain.Close)

	ln, err := net.Listen("tcp", "192.0.2.2:0")
	if err != nil {
		t.Skipf("no non-loopback address to bind for the plaintext replica: %v", err)
	}
	var asked atomic.Int32
	srv := grpc.NewServer()
	queuev1.RegisterQueueServiceServer(srv, countingQueue{asked: &asked})
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)

	remote := f.reps[1]
	remote.addr = ln.Addr().String()
	f.reps[1] = remote

	args := f.recoverArgs(f.reps)
	for i := range args {
		if args[i] == "--chain-rpc" {
			args[i+1] = chain.URL
		}
	}
	prev := recoverPolicyLoader
	recoverPolicyLoader = func(string, string, string, []byte) (recoverPolicy, error) { return f.policyOf(3), nil }
	defer func() { recoverPolicyLoader = prev }()
	var out strings.Builder
	runErr := runQueueRecover(args, &out)

	if n := asked.Load(); n != 0 {
		t.Fatalf("the plaintext replica was asked %d times: the question must never go in plaintext\n%s", n, out.String())
	}
	if !strings.Contains(out.String(), remote.providerHex) {
		t.Fatalf("the plaintext replica must be named as not answering, got err=%v\n%s", runErr, out.String())
	}
	if f.pendingState(t).Pending == nil {
		t.Fatal("the entry must stay pending when a replica off loopback does not answer over TLS")
	}
}
