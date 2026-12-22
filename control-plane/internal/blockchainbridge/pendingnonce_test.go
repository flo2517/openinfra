package blockchainbridge

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/blake2b"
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

// Another process took the slot between the nonce read and the submission: the
// call is signed again with the new nonce and no tip, so the other transaction
// stays in the pool.
func TestSubmitDirectPendingSignsAgainInsteadOfRaisingTheTip(t *testing.T) {
	var signed [][]byte
	reads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params []any           `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		response := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		hash := "0x" + strings.Repeat("11", 32)
		switch req.Method {
		case "state_getRuntimeVersion":
			response["result"] = map[string]any{"specVersion": supportedSpecVersion, "transactionVersion": supportedTransactionVersion}
		case "chain_getBlockHash", "chain_getFinalizedHead":
			response["result"] = hash
		case "chain_getHeader":
			response["result"] = map[string]any{"number": "0x10", "parentHash": hash}
		case "system_accountNextIndex":
			response["result"] = 7 + reads
			reads++
		case "author_submitExtrinsic":
			extrinsic, err := decodeHex(req.Params[0].(string))
			if err != nil {
				t.Error(err)
			}
			signed = append(signed, extrinsic)
			if len(signed) == 1 {
				response["error"] = map[string]any{"code": 1014, "message": "Priority is too low"}
				break
			}
			digest := blake2b.Sum256(extrinsic)
			response["result"] = "0x" + hex.EncodeToString(digest[:])
		default:
			t.Errorf("unexpected RPC method %q", req.Method)
		}
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()
	rpc, err := NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	signer := newPKCS8TestRegistrar(t, rpc, "validator")

	if err := signer.SubmitDirectPending(context.Background(), []byte{16, 5}); err != nil {
		t.Fatal(err)
	}
	if len(signed) != 2 {
		t.Fatalf("submitted %d extrinsics, want 2", len(signed))
	}
	for i, want := range []uint64{7, 8} {
		nonce, ok := extrinsicNonce(signed[i])
		if !ok || nonce != want {
			t.Errorf("submission %d: nonce %d, want %d", i, nonce, want)
		}
		// The call is the last two bytes; the tip is the byte before it.
		if tip := signed[i][len(signed[i])-3]; tip != 0 {
			t.Errorf("submission %d: tip byte %d, want 0", i, tip)
		}
	}
}
