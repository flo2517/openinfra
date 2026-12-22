package blockchainbridge

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// pendingNonceRPC answers the three JSON-RPC methods the nonce helpers use. The
// pool's next index is 7 (one transaction is pending) while the finalized
// account nonce is 5. Each system_accountNextIndex call returns the next value
// in pool, so a retry can be seen to read it again.
func pendingNonceRPC(t *testing.T, pool []uint64) (*RPCClient, *[]string) {
	t.Helper()
	var calls []string
	next := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params []any           `json:"params"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			t.Errorf("bad request: %v", err)
		}
		calls = append(calls, req.Method)
		var result any
		switch req.Method {
		case "system_accountNextIndex":
			if len(req.Params) != 1 || req.Params[0] != SS58Account(testPendingAccount()) {
				t.Errorf("system_accountNextIndex params = %v", req.Params)
			}
			i := next
			if i >= len(pool) {
				i = len(pool) - 1
			}
			next++
			result = pool[i]
		case "chain_getFinalizedHead":
			result = "0x" + "11" + "00000000000000000000000000000000000000000000000000000000000000"[0:62]
		case "state_getStorage":
			// AccountInfo nonce, little-endian u32 = 5.
			result = "0x05000000"
		default:
			t.Errorf("unexpected RPC method %q", req.Method)
		}
		payload, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(req.ID), "result": result})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}))
	t.Cleanup(server.Close)
	rpc, err := NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	return rpc, &calls
}

func testPendingAccount() [32]byte {
	var account [32]byte
	for i := range account {
		account[i] = 1
	}
	return account
}

func testRegistrarForNonces(t *testing.T, rpc *RPCClient) *Registrar {
	t.Helper()
	return &Registrar{rpc: rpc, account: testPendingAccount()}
}

func TestSS58AccountMatchesTheKnownAliceAddress(t *testing.T) {
	// Alice's well-known dev account, prefix 42.
	alice, err := decodeHex("0xd43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d")
	if err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	copy(key[:], alice)
	if got := SS58Account(key); got != "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY" {
		t.Fatalf("SS58Account(alice) = %s", got)
	}
}

func TestPendingNonceCountsTheTransactionPool(t *testing.T) {
	rpc, _ := pendingNonceRPC(t, []uint64{7})
	r := testRegistrarForNonces(t, rpc)
	ctx := context.Background()

	pending, err := r.pendingAccountNonce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	finalized, err := r.finalizedAccountNonce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if pending != 7 || finalized != 5 {
		t.Fatalf("pending=%d finalized=%d; want 7 and 5 (a pending transaction must move the next nonce)", pending, finalized)
	}
}

func TestPendingNonceIsReadAgainOnEachCall(t *testing.T) {
	// The first read sees the pending transaction at nonce 7; after a refusal the
	// retry must read again and get 8, never reuse the first value.
	rpc, calls := pendingNonceRPC(t, []uint64{7, 8})
	r := testRegistrarForNonces(t, rpc)
	ctx := context.Background()

	first, err := r.pendingAccountNonce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	second, err := r.pendingAccountNonce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if first != 7 || second != 8 {
		t.Fatalf("first=%d second=%d; want 7 then 8", first, second)
	}
	reads := 0
	for _, m := range *calls {
		if m == "system_accountNextIndex" {
			reads++
		}
	}
	if reads != 2 {
		t.Fatalf("system_accountNextIndex read %d times; want 2", reads)
	}
}
