package blockchainbridge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/crypto/blake2b"
)

// newTipBumpTestRegistrar builds a Registrar with a freshly generated
// Ed25519 key, talking to rpc -- deliberately not going through
// NewRegistrarFromPKCS8File (which requires a PEM file on disk) since
// these tests only exercise submitSigned, a package-internal method that
// needs nothing but a signing key and an RPCClient.
func newTipBumpTestRegistrar(t *testing.T, rpc *RPCClient) *Registrar {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	registrar := &Registrar{rpc: rpc, privateKey: privateKey}
	copy(registrar.account[:], privateKey.Public().(ed25519.PublicKey))
	return registrar
}

// rpcRequest mirrors the subset of the JSON-RPC envelope this test's mock
// server needs to read.
type rpcRequest struct {
	ID     uint64   `json:"id"`
	Method string   `json:"method"`
	Params []string `json:"params"`
}

// decodeExtrinsicTip parses ChargeTransactionPayment's Compact<Balance>
// back out of a raw, hex-decoded extrinsic -- the extra field's shape is
// Era(2 bytes, MORTAL since ADR-046/#230) ++ Compact(nonce) ++
// Compact(tip) (ADR-032 Sec3's tip slot, kept byte-identical by
// ADR-046 Sec1), sitting right after extrinsic := Compact(len(body)) ++
// body, and body := version(1) ++ signerType(1) ++ account(32) ++
// sigType(1) ++ signature(64) ++ extra ++ call.
func decodeExtrinsicTip(t *testing.T, raw []byte) uint64 {
	t.Helper()
	_, lenOffset, err := decodeCompactUint(raw)
	if err != nil {
		t.Fatalf("decode extrinsic length prefix: %v", err)
	}
	body := raw[lenOffset:]
	const fixedPrefix = 1 + 1 + 32 + 1 + 64 // version + signerType + account + sigType + signature
	if len(body) < fixedPrefix+2 {
		t.Fatalf("extrinsic body shorter than its fixed-size prefix: %d bytes", len(body))
	}
	extra := body[fixedPrefix:]
	// The era is MORTAL (ADR-046/#230): a 2-byte period/phase u16 LE,
	// never the single Immortal byte the pre-#230 runtime accepted.
	afterEra := extra[2:]
	_, nonceLen, err := decodeCompactUint(afterEra)
	if err != nil {
		t.Fatalf("decode nonce from extra: %v", err)
	}
	tipBytes := afterEra[nonceLen:]
	tip, _, err := decodeCompactUint(tipBytes)
	if err != nil {
		t.Fatalf("decode tip from extra: %v", err)
	}
	return tip
}

// The fixed finalized head the tip-bump mock reports: the era anchor
// submitSigned reads before every submission (ADR-046/#230 -- the mortal
// era is anchored at the verified finalized head).
var (
	tipBumpFinalizedHash   = "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	tipBumpFinalizedNumber = "0x64" // 100
)

// tipBumpMockServer implements just enough of the node's JSON-RPC surface
// to drive submitSigned: the era anchor's two reads (chain_getFinalizedHead
// + chain_getHeader) and author_submitExtrinsic -- the first
// len(errorCodes) submissions fail with the given RPC error codes (in
// order), and every call after that succeeds, computing the real
// extrinsic hash from the submitted bytes (mirroring what a real node's
// hash-matches-what-we-signed check would see) so submitSigned's own
// "Substrate returned an unexpected extrinsic hash" guard never trips.
// Every submission's bytes are recorded, in order, in *calls.
func tipBumpMockServer(t *testing.T, errorCodes []int64, calls *[][]byte) *httptest.Server {
	t.Helper()
	// taken counts the slots other transactions took: each 1014 means one more nonce is taken.
	taken := uint64(0)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read request body: %v", err)
		}
		var req rpcRequest
		if err := json.Unmarshal(body, &req); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		switch req.Method {
		case "chain_getFinalizedHead":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%q}`, req.ID, tipBumpFinalizedHash)
			return
		case "chain_getHeader":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"parentHash":%q,"number":%q,"stateRoot":%q,"extrinsicsRoot":%q}}`,
				req.ID, tipBumpFinalizedHash, tipBumpFinalizedNumber, tipBumpFinalizedHash, tipBumpFinalizedHash)
			return
		case "system_accountNextIndex":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%d}`, req.ID, taken)
			return
		case "author_submitExtrinsic":
		default:
			t.Fatalf("unexpected RPC method %q", req.Method)
		}
		if len(req.Params) != 1 {
			t.Fatalf("expected exactly one param, got %d", len(req.Params))
		}
		raw, err := decodeHex(req.Params[0])
		if err != nil {
			t.Fatalf("decode submitted extrinsic hex: %v", err)
		}

		attemptIndex := len(*calls)
		*calls = append(*calls, raw)

		if attemptIndex < len(errorCodes) {
			if errorCodes[attemptIndex] == 1014 {
				taken++
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"error":{"code":%d,"message":"mock rejection"}}`, req.ID, errorCodes[attemptIndex])
			return
		}
		hash := blake2b.Sum256(raw)
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":"0x%x"}`, req.ID, hash[:])
	}))
}

func testSubmitSignedArgs() (call []byte, nonce uint64, version RuntimeVersion, genesis [32]byte) {
	call = []byte{sudoPalletIndex, sudoCallIndex, providerRegistryPalletIndex, setStatusCallIndex}
	nonce = 0
	version = RuntimeVersion{SpecVersion: supportedSpecVersion, TransactionVersion: supportedTransactionVersion}
	return call, nonce, version, genesis
}

// TestSubmitSignedDoesNotBumpOnANonPriorityTooLowError is the regression
// guard mirroring IsTemporarilyBanned's own testing discipline: a non-1014
// error -- including 1012, which needs the opposite response (#157's
// MaxBackoff jump, not a tip bump, since retrying an identical extrinsic
// cannot help) -- must not trigger any tip bump. submitSigned returns
// immediately after the single attempt, and the returned error is still
// recognizable by IsTemporarilyBanned, proving the caller-level #157
// handoff is reachable unchanged.
func TestSubmitSignedDoesNotBumpOnANonPriorityTooLowError(t *testing.T) {
	cases := map[string]int64{
		"temporarily_banned_1012":  1012,
		"invalid_transaction_1010": 1010,
		"unrelated_rpc_error":      -32601,
	}
	for name, code := range cases {
		t.Run(name, func(t *testing.T) {
			var calls [][]byte
			server := tipBumpMockServer(t, []int64{code, code, code, code, code}, &calls)
			defer server.Close()
			rpc, err := NewRPCClient(server.URL, server.Client())
			if err != nil {
				t.Fatalf("configure RPC client: %v", err)
			}
			registrar := newTipBumpTestRegistrar(t, rpc)

			call, nonce, version, genesis := testSubmitSignedArgs()
			_, err = registrar.submitSigned(context.Background(), call, nonce, version, genesis)
			if err == nil {
				t.Fatal("expected submitSigned to return an error")
			}
			if len(calls) != 1 {
				t.Fatalf("expected exactly 1 submission attempt (no tip bump), got %d", len(calls))
			}
			if code == 1012 && !IsTemporarilyBanned(err) {
				t.Fatalf("expected the untouched 1012 error to still satisfy IsTemporarilyBanned, got %v", err)
			}
			if code == 1014 {
				t.Fatal("test setup bug: 1014 belongs in the bump test, not the no-bump regression guard")
			}
		})
	}
}

func decodeExtrinsicNonce(t *testing.T, raw []byte) uint64 {
	t.Helper()
	_, lenOffset, err := decodeCompactUint(raw)
	if err != nil {
		t.Fatalf("decode extrinsic length prefix: %v", err)
	}
	body := raw[lenOffset:]
	const fixedPrefix = 1 + 1 + 32 + 1 + 64
	afterEra := body[fixedPrefix:][2:]
	nonce, _, err := decodeCompactUint(afterEra)
	if err != nil {
		t.Fatalf("decode nonce: %v", err)
	}
	return nonce
}

// NL1 (CP-21): a priority refusal re-reads the pending nonce and signs again at tip 0; the tip is
// never raised, because a higher tip would evict the transaction that took the slot.
func TestSubmitSignedReReadsTheNonceAndKeepsTipZero(t *testing.T) {
	var calls [][]byte
	server := tipBumpMockServer(t, []int64{1014}, &calls)
	defer server.Close()
	rpc, err := NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatalf("configure RPC client: %v", err)
	}
	registrar := newTipBumpTestRegistrar(t, rpc)
	call, nonce, version, genesis := testSubmitSignedArgs()
	if _, err := registrar.submitSigned(context.Background(), call, nonce, version, genesis); err != nil {
		t.Fatalf("submitSigned: expected success after one re-read, got %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("want 2 submissions, got %d", len(calls))
	}
	if n := decodeExtrinsicNonce(t, calls[1]); n != 1 {
		t.Fatalf("resubmission nonce = %d, want the re-read pending nonce 1", n)
	}
	for i, raw := range calls {
		if tip := decodeExtrinsicTip(t, raw); tip != 0 {
			t.Fatalf("submission %d carries tip %d; the tip must stay 0", i, tip)
		}
	}
}

// The re-read is bounded: after maxNonceRetries refusals the last one is returned, at tip 0.
func TestSubmitSignedStopsRereadingAfterTheBound(t *testing.T) {
	codes := make([]int64, maxNonceRetries+5)
	for i := range codes {
		codes[i] = 1014
	}
	var calls [][]byte
	server := tipBumpMockServer(t, codes, &calls)
	defer server.Close()
	rpc, err := NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatalf("configure RPC client: %v", err)
	}
	registrar := newTipBumpTestRegistrar(t, rpc)
	call, nonce, version, genesis := testSubmitSignedArgs()
	if _, err := registrar.submitSigned(context.Background(), call, nonce, version, genesis); !IsPriorityTooLow(err) {
		t.Fatalf("want the last 1014 returned, got %v", err)
	}
	if len(calls) != maxNonceRetries+1 {
		t.Fatalf("attempts = %d, want %d", len(calls), maxNonceRetries+1)
	}
	for i, raw := range calls {
		if tip := decodeExtrinsicTip(t, raw); tip != 0 {
			t.Fatalf("attempt %d carries tip %d", i, tip)
		}
	}
}
