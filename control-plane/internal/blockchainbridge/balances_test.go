package blockchainbridge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEncodeTransferAllowDeathCallMatchesPalletFieldOrder(t *testing.T) {
	var dest [32]byte
	dest[0] = 0x42
	dest[31] = 0x99
	amount := uint64(2_010)

	got := encodeTransferAllowDeathCall(dest, amount)

	want := []byte{balancesPalletIndex, transferAllowDeathCallIndex, multiAddressIdTag}
	want = append(want, dest[:]...)
	want = append(want, compactUint(amount)...)

	if string(got) != string(want) {
		t.Fatalf("encodeTransferAllowDeathCall() = %x, want %x", got, want)
	}
	// pallet index (1) + call index (1) + MultiAddress tag (1) + AccountId (32) + compact(2010) (2 bytes, two-byte compact mode).
	if len(got) != 1+1+1+32+2 {
		t.Fatalf("encodeTransferAllowDeathCall() length = %d, want %d", len(got), 1+1+1+32+2)
	}
}

func TestEncodeTransferAllowDeathCallUsesCompactAmountEncoding(t *testing.T) {
	var dest [32]byte
	cases := []struct {
		name       string
		amount     uint64
		compactLen int
	}{
		{"single-byte mode", 63, 1},
		{"two-byte mode", 1_000, 2},
		{"four-byte mode", 100_000, 4},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := encodeTransferAllowDeathCall(dest, c.amount)
			fixedPrefix := 1 + 1 + 1 + 32
			if len(got) != fixedPrefix+c.compactLen {
				t.Fatalf("encodeTransferAllowDeathCall(%d) length = %d, want %d", c.amount, len(got), fixedPrefix+c.compactLen)
			}
			if string(got[fixedPrefix:]) != string(compactUint(c.amount)) {
				t.Fatalf("encodeTransferAllowDeathCall(%d) compact suffix = %x, want %x", c.amount, got[fixedPrefix:], compactUint(c.amount))
			}
		})
	}
}

// --- the ADR-044 Amendment 1 rule-5 dev gate (review B2) -------------------

// systemChainServer is a minimal JSON-RPC server answering system_chain
// with the configured result (or error), the httptest discipline
// registrar_bond_test.go established.
func systemChainServer(t *testing.T, result string, rpcErr bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Method string `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if request.Method != "system_chain" {
			http.Error(w, "unsupported method "+request.Method, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if rpcErr {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"chain unreachable"}}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": 1, "result": result,
		})
	}))
}

func newGateTestRegistrar(t *testing.T, server *httptest.Server) *Registrar {
	t.Helper()
	rpc, err := NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatalf("configure RPC client: %v", err)
	}
	return &Registrar{rpc: rpc}
}

func TestJoinFloatPermittedFollowsTheDevSpecNames(t *testing.T) {
	cases := []struct {
		name    string
		chain   string
		rpcErr  bool
		want    bool
		wantErr bool
	}{
		{"the openinfra-dev spec name permits", "OpenInfra Development", false, true, false},
		{"the openinfra-local spec name permits", "OpenInfra Local Testnet", false, true, false},
		{"a production chain name refuses", "Some Production Chain", false, false, false},
		{"an unknown spec name refuses", "", false, false, false},
		// FAIL-CLOSED: an unverifiable chain is never a "yes".
		{"an RPC error refuses with the error", "", true, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			server := systemChainServer(t, c.chain, c.rpcErr)
			defer server.Close()
			registrar := newGateTestRegistrar(t, server)
			permitted, err := registrar.JoinFloatPermitted(context.Background())
			if c.wantErr {
				if err == nil {
					t.Fatal("JoinFloatPermitted() error = nil, want the RPC error")
				}
			} else if err != nil {
				t.Fatalf("JoinFloatPermitted() error = %v, want nil", err)
			}
			if permitted != c.want {
				t.Fatalf("JoinFloatPermitted() = %v, want %v (chain %q)", permitted, c.want, c.chain)
			}
		})
	}
}

// The gate keys on the chain spec NAME (system_chain), and the two dev
// names map 1:1 onto the two dev spec ids -- the same table
// fund-dev-providers.sh guards (blockchain/node/src/chain_spec.rs).
func TestDevChainNamesTableMatchesTheChainSpec(t *testing.T) {
	if len(devChainNames) != 2 {
		t.Fatalf("devChainNames has %d entries, want exactly the two dev specs", len(devChainNames))
	}
	for name, id := range devChainNames {
		switch id {
		case "openinfra-dev":
			if name != "OpenInfra Development" {
				t.Fatalf("openinfra-dev maps to %q, want the chain spec's name", name)
			}
		case "openinfra-local":
			if name != "OpenInfra Local Testnet" {
				t.Fatalf("openinfra-local maps to %q, want the chain spec's name", name)
			}
		default:
			t.Fatalf("unexpected dev chain id %q", id)
		}
	}
}
