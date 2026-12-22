package tenantobjects

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// registryServer answers the two JSON-RPC methods Registry uses.
func registryServer(t *testing.T, records map[string][]byte, fail bool) Registry {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     uint64   `json:"id"`
			Method string   `json:"method"`
			Params []string `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&request)
		var result any
		switch {
		case fail:
			http.Error(w, "down", http.StatusBadGateway)
			return
		case request.Method == "chain_getFinalizedHead":
			result = "0xhead"
		case request.Method == "state_getStorage" && request.Params[1] == "0xhead":
			if record, ok := records[request.Params[0]]; ok {
				result = "0x" + hex.EncodeToString(record)
			}
		default:
			t.Errorf("unexpected call %s %v", request.Method, request.Params)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": result})
	}))
	t.Cleanup(server.Close)
	rpc, err := blockchainbridge.NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	return Registry{RPC: rpc}
}

func TestRegistryGivesOnlyTheKeyOfAProviderInGoodStanding(t *testing.T) {
	account := [32]byte{7}
	key := [32]byte{9}
	record := func(status byte) map[string][]byte {
		value := append(append(account[:], key[:]...), status)
		return map[string][]byte{blockchainbridge.MapStorageKey("ProviderRegistry", "Providers", account[:]): value}
	}
	for status := byte(0); status <= 5; status++ {
		got, err := registryServer(t, record(status), false).NodeKey(context.Background(), account)
		if ok := status < providerSuspended; ok != (err == nil) || (ok && got != key) {
			t.Errorf("status %d: %x, %v", status, got, err)
		}
	}
	for name, registry := range map[string]Registry{
		"absent":      registryServer(t, nil, false),
		"unreadable":  registryServer(t, record(2), true),
		"wrong shape": registryServer(t, map[string][]byte{blockchainbridge.MapStorageKey("ProviderRegistry", "Providers", account[:]): {1, 2}}, false),
	} {
		if _, err := registry.NodeKey(context.Background(), account); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The two statuses this package refuses are positions in a runtime enum.
func TestProviderStatusNumbersMatchTheRuntime(t *testing.T) {
	source, err := os.ReadFile("../../../blockchain/pallets/provider-registry/src/lib.rs")
	if err != nil {
		t.Fatal(err)
	}
	body := regexp.MustCompile(`(?s)pub enum ProviderStatus \{(.*?)\}`).FindSubmatch(source)
	if body == nil {
		t.Fatal("ProviderStatus not found")
	}
	var variants []string
	for _, line := range strings.Split(string(body[1]), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "//") {
			variants = append(variants, strings.TrimSuffix(line, ","))
		}
	}
	if len(variants) != 5 || variants[providerSuspended] != "Suspended" || variants[providerRemoved] != "Removed" {
		t.Fatalf("ProviderStatus is now %v", variants)
	}
}
