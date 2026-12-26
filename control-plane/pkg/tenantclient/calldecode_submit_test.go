package tenantclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// fakeSubmitNode answers the reads SubmitCall makes and counts what it is asked for.
type fakeSubmitNode struct {
	mu        sync.Mutex
	genesis   [32]byte
	specReads int
	submitted int
}

func (n *fakeSubmitNode) serve(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		n.mu.Lock()
		defer n.mu.Unlock()
		var result string
		switch req.Method {
		case "state_getRuntimeVersion":
			n.specReads++
			result = fmt.Sprintf(`{"specVersion":%d,"transactionVersion":%d}`, SupportedSpecVersion, SupportedTransactionVersion)
		case "chain_getBlockHash":
			result = fmt.Sprintf(`"0x%x"`, n.genesis)
		case "chain_getFinalizedHead":
			result = `"0x` + fmt.Sprintf("%064x", 2) + `"`
		case "chain_getHeader":
			result = `{"number":"0x2a"}`
		case "system_accountNextIndex":
			result = `0`
		case "state_getStorage":
			result = `null` // no rotation on this chain: the key acts for itself
		case "author_submitExtrinsic":
			n.submitted++
			result = `"0x` + fmt.Sprintf("%064x", 1) + `"`
		default:
			t.Errorf("unexpected method %s", req.Method)
			result = `null`
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, result)
	}))
}

// CD1: a node that answers a genesis other than the pinned one must not get a signature.
func TestSubmitCallRefusesANodeThatDiffersFromThePin(t *testing.T) {
	pinned := [32]byte{0x11}
	node := &fakeSubmitNode{genesis: [32]byte{0x22}}
	srv := node.serve(t)
	defer srv.Close()
	client, err := NewClient(srv.URL, make([]byte, 32), http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	client.PinGenesis(pinned)
	if _, err := client.SubmitCall(context.Background(), EncodeRequestCompletionCall(7)); err == nil {
		t.Fatal("a node with another genesis must be refused before signing")
	}
	if node.submitted != 0 {
		t.Fatalf("nothing may be submitted, got %d submissions", node.submitted)
	}
}

// CD2: the runtime pair is read once, the one that is checked and then signed.
func TestSubmitCallReadsTheRuntimePairOnce(t *testing.T) {
	node := &fakeSubmitNode{genesis: [32]byte{0x11}}
	srv := node.serve(t)
	defer srv.Close()
	client, err := NewClient(srv.URL, make([]byte, 32), http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	client.PinGenesis(node.genesis)
	if _, err := client.SubmitCall(context.Background(), EncodeRequestCompletionCall(7)); err != nil {
		t.Fatal(err)
	}
	if node.specReads != 1 {
		t.Fatalf("the runtime version was read %d times, want 1", node.specReads)
	}
	if node.submitted != 1 {
		t.Fatalf("submitted %d times, want 1", node.submitted)
	}
}
