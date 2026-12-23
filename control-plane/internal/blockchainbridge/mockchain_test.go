package blockchainbridge

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/blake2b"
)

// mockChain is the part of the Substrate RPC surface a signed submission
// needs: a transaction pool, blocks sealed on demand, and per-account nonces
// that advance when an extrinsic is included.
type mockChain struct {
	mu      sync.Mutex
	blocks  []mockBlock
	pending [][]byte
	nonces  map[[32]byte]uint32
	server  *httptest.Server
}

type mockBlock struct {
	hash       [32]byte
	parentHash [32]byte
	number     uint64
	extrinsics [][]byte
}

func newMockChain(t *testing.T) *mockChain {
	t.Helper()
	chain := &mockChain{
		blocks: []mockBlock{{hash: mockBlockHash(0, [32]byte{}, nil)}},
		nonces: map[[32]byte]uint32{},
	}
	chain.server = httptest.NewServer(http.HandlerFunc(chain.serve))
	t.Cleanup(chain.server.Close)
	return chain
}

func mockBlockHash(number uint64, parent [32]byte, extrinsics [][]byte) [32]byte {
	seed := binary.LittleEndian.AppendUint64(nil, number)
	seed = append(seed, parent[:]...)
	for _, extrinsic := range extrinsics {
		digest := blake2b.Sum256(extrinsic)
		seed = append(seed, digest[:]...)
	}
	return blake2b.Sum256(seed)
}

func (c *mockChain) url() string { return c.server.URL }

// seal produces one block holding every pending extrinsic and returns its
// number.
func (c *mockChain) seal() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	parent := c.blocks[len(c.blocks)-1]
	block := mockBlock{number: parent.number + 1, parentHash: parent.hash, extrinsics: c.pending}
	block.hash = mockBlockHash(block.number, block.parentHash, block.extrinsics)
	for _, raw := range block.extrinsics {
		if account, ok := extrinsicSigner(raw); ok {
			c.nonces[account]++
		}
	}
	c.blocks = append(c.blocks, block)
	c.pending = nil
	return block.number
}

func (c *mockChain) pendingCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pending)
}

// extrinsicSigner reads the account of a signed extrinsic: Compact(len) ++
// version(1) signerType(1) account(32) ++ ...
func extrinsicSigner(raw []byte) ([32]byte, bool) {
	_, offset, err := decodeCompactUint(raw)
	if err != nil || len(raw[offset:]) < 2+32 {
		return [32]byte{}, false
	}
	return [32]byte(raw[offset+2 : offset+34]), true
}

func (c *mockChain) serve(w http.ResponseWriter, r *http.Request) {
	var envelope struct {
		ID     uint64 `json:"id"`
		Method string `json:"method"`
		Params []any  `json:"params"`
	}
	body, err := io.ReadAll(r.Body)
	if err == nil {
		err = json.Unmarshal(body, &envelope)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	response := map[string]any{"jsonrpc": "2.0", "id": envelope.ID}
	if result, err := c.dispatch(envelope.Method, envelope.Params); err != nil {
		response["error"] = map[string]any{"code": -32000, "message": err.Error()}
	} else {
		response["result"] = result
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

func (c *mockChain) dispatch(method string, params []any) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch method {
	case "state_getRuntimeVersion":
		return map[string]any{"specVersion": supportedSpecVersion, "transactionVersion": supportedTransactionVersion}, nil

	case "chain_getFinalizedHead":
		// Nothing here waits for finality, so genesis stays the finalized head.
		return "0x" + hex.EncodeToString(c.blocks[0].hash[:]), nil

	case "chain_getHeader":
		block := c.blocks[len(c.blocks)-1]
		if len(params) > 0 {
			want, err := hexParam(params, 0)
			if err != nil {
				return nil, err
			}
			found := false
			for _, candidate := range c.blocks {
				if bytes.Equal(candidate.hash[:], want) {
					block, found = candidate, true
				}
			}
			if !found {
				return nil, fmt.Errorf("unknown block hash %x", want)
			}
		}
		return map[string]any{
			"parentHash":     "0x" + hex.EncodeToString(block.parentHash[:]),
			"number":         fmt.Sprintf("0x%x", block.number),
			"stateRoot":      "0x" + strings.Repeat("00", 32),
			"extrinsicsRoot": "0x" + strings.Repeat("00", 32),
		}, nil

	case "chain_getBlockHash":
		if len(params) == 0 {
			return nil, fmt.Errorf("chain_getBlockHash needs a number")
		}
		number, ok := params[0].(float64)
		if !ok {
			return nil, fmt.Errorf("chain_getBlockHash needs a number, got %v", params[0])
		}
		if int(number) >= len(c.blocks) {
			return nil, nil
		}
		return "0x" + hex.EncodeToString(c.blocks[int(number)].hash[:]), nil

	case "state_getStorage":
		key, err := hexParam(params, 0)
		if err != nil {
			return nil, err
		}
		// System.Account: twox128 x2, blake2_128(account), account.
		prefix := append(twox128([]byte("System")), twox128([]byte("Account"))...)
		if len(key) != 32+16+32 || !bytes.Equal(key[:32], prefix) {
			return nil, nil
		}
		value := make([]byte, 68)
		binary.LittleEndian.PutUint32(value, c.nonces[[32]byte(key[48:])])
		return "0x" + hex.EncodeToString(value), nil

	case "author_submitExtrinsic":
		raw, err := hexParam(params, 0)
		if err != nil {
			return nil, err
		}
		c.pending = append(c.pending, raw)
		digest := blake2b.Sum256(raw)
		return "0x" + hex.EncodeToString(digest[:]), nil

	default:
		return nil, fmt.Errorf("mock chain: unsupported RPC method %q", method)
	}
}

func hexParam(params []any, index int) ([]byte, error) {
	if index >= len(params) {
		return nil, fmt.Errorf("missing parameter %d", index)
	}
	value, ok := params[index].(string)
	if !ok {
		return nil, fmt.Errorf("parameter %d is not a string", index)
	}
	return hex.DecodeString(strings.TrimPrefix(value, "0x"))
}
