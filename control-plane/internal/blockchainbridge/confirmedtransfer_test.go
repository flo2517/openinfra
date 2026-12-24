package blockchainbridge

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"
)

// transferNode is a minimal chain for TransferConfirmed: block 16 is the
// finalized head at signing time, and a submitted extrinsic goes to block 17.
type transferNode struct {
	mu          sync.Mutex
	submitCode  int    // JSON-RPC error answered to the submission
	submitHTTP  int    // HTTP status answered to the submission
	finalized   bool   // block 17 becomes final once submitted
	credit      uint64 // added to the destination in block 17
	readFailure bool   // the first read of block 17 fails
	extrinsics  []string
	submissions int
}

func blockHashHex(number uint64) string {
	var hash [32]byte
	binary.LittleEndian.PutUint64(hash[:], number+1)
	return "0x" + hex.EncodeToString(hash[:])
}

func (n *transferNode) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var request struct {
		ID     uint64
		Method string
		Params []any
	}
	_ = json.Unmarshal(raw, &request)
	n.mu.Lock()
	defer n.mu.Unlock()

	answer := map[string]any{"jsonrpc": "2.0", "id": request.ID}
	head := uint64(16)
	if n.finalized && len(n.extrinsics) > 0 {
		head = 17
	}
	switch request.Method {
	case "state_getRuntimeVersion":
		answer["result"] = map[string]any{"specVersion": supportedSpecVersion, "transactionVersion": supportedTransactionVersion}
	case "chain_getBlockHash":
		answer["result"] = blockHashHex(uint64(request.Params[0].(float64)))
	case "chain_getFinalizedHead":
		answer["result"] = blockHashHex(head)
	case "chain_getHeader":
		number := "0x10"
		if request.Params[0] == blockHashHex(17) {
			number = "0x11"
		}
		answer["result"] = map[string]any{"number": number, "parentHash": blockHashHex(15)}
	case "chain_getBlock":
		if n.readFailure {
			n.readFailure = false
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		answer["result"] = map[string]any{
			"block": map[string]any{
				"header":     map[string]any{"number": "0x11", "parentHash": blockHashHex(16)},
				"extrinsics": n.extrinsics,
			},
			"justifications": nil,
		}
	case "system_accountNextIndex":
		answer["result"] = uint64(0)
	case "state_getStorage":
		if request.Params[0] != accountStorageKey([32]byte{9}) {
			answer["result"] = nil // the signer's account: nonce 0
			break
		}
		value := make([]byte, 68)
		free := uint64(5)
		if request.Params[1] == blockHashHex(17) {
			free += n.credit
		}
		binary.LittleEndian.PutUint64(value[16:24], free)
		answer["result"] = "0x" + hex.EncodeToString(value)
	case "author_submitExtrinsic":
		n.submissions++
		if n.submitHTTP != 0 {
			w.WriteHeader(n.submitHTTP)
			return
		}
		if n.submitCode != 0 {
			answer["error"] = map[string]any{"code": n.submitCode, "message": "refused"}
			break
		}
		encoded := request.Params[0].(string)
		n.extrinsics = append(n.extrinsics, encoded)
		body, _ := decodeHex(encoded)
		digest := blake2b.Sum256(body)
		answer["result"] = "0x" + hex.EncodeToString(digest[:])
	}
	_ = json.NewEncoder(w).Encode(answer)
}

func transfer(t *testing.T, node *transferNode, timeout time.Duration) error {
	t.Helper()
	server := httptest.NewServer(node)
	t.Cleanup(server.Close)
	rpc, err := NewRPCClient(server.URL, &http.Client{})
	if err != nil {
		t.Fatalf("configure RPC: %v", err)
	}
	registrar := newPKCS8TestRegistrar(t, rpc, "faucet")
	registrar.pollInterval = time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return registrar.TransferConfirmed(ctx, [32]byte{9}, 1000)
}

func TestTransferConfirmedReturnsOnceFinalizedAndCredited(t *testing.T) {
	node := &transferNode{finalized: true, credit: 1000, readFailure: true}
	if err := transfer(t, node, 5*time.Second); err != nil {
		t.Fatalf("transfer: %v", err)
	}
	if len(node.extrinsics) != 1 {
		t.Fatalf("submitted %d extrinsics, want 1", len(node.extrinsics))
	}
}

func TestTransferConfirmedClassifiesFailures(t *testing.T) {
	cases := []struct {
		name    string
		node    *transferNode
		notSent bool
	}{
		{"invalid", &transferNode{submitCode: 1010}, true},
		{"priority too low", &transferNode{submitCode: 1014}, true},
		{"already imported", &transferNode{submitCode: 1013}, false},
		{"internal error", &transferNode{submitCode: -32603}, false},
		{"gateway error", &transferNode{submitHTTP: http.StatusBadGateway}, false},
		{"not finalized", &transferNode{}, false},
		{"not credited", &transferNode{finalized: true, credit: 999}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := transfer(t, c.node, 100*time.Millisecond)
			if err == nil {
				t.Fatal("want an error")
			}
			if got := errors.Is(err, ErrTransferNotSent); got != c.notSent {
				t.Fatalf("not sent = %v, want %v (%v)", got, c.notSent, err)
			}
			// No refusal is answered with a second, higher-tip submission.
			if c.node.submissions != 1 {
				t.Fatalf("submissions = %d, want 1", c.node.submissions)
			}
		})
	}
}

func TestTransferConfirmedNotSentWhenTheNodeIsDown(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()
	rpc, err := NewRPCClient(server.URL, &http.Client{})
	if err != nil {
		t.Fatalf("configure RPC: %v", err)
	}
	err = newPKCS8TestRegistrar(t, rpc, "faucet").TransferConfirmed(context.Background(), [32]byte{9}, 1)
	if !errors.Is(err, ErrTransferNotSent) {
		t.Fatalf("error = %v, want ErrTransferNotSent", err)
	}
}
