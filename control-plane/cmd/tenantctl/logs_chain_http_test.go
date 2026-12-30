package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfra/network/internal/observationbatch"
	"github.com/openinfra/network/internal/queueregistry"
)

// A chain served over real HTTP: block hash at height h is [h, 0, ...] for every finalized height.
func chainServer(t *testing.T, down bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		if err := json.Unmarshal(body, &req); err != nil || req.Method != "chain_getBlockHash" {
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		height := uint64(req.Params[0].(float64))
		var hash [32]byte
		hash[0] = byte(height)
		hexText := "0x"
		const digits = "0123456789abcdef"
		for _, b := range hash {
			hexText += string([]byte{digits[b>>4], digits[b&15]})
		}
		resp, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": hexText})
		w.Write(resp)
	}))
}

// The chain path over HTTP: a head that matches the chain is kept, a head the chain contradicts is refused,
// a head above the finalized height is refused, and a head just above it is set aside as unchecked.
func TestHeadsAreCheckedAgainstAChainServedOverHTTP(t *testing.T) {
	srv := chainServer(t, false)
	defer srv.Close()
	rpc := queueregistry.NewHTTPRPC(srv.URL)
	const finalized = 100
	good := observationbatch.Head{Height: 10}
	good.BlockHash[0] = 10
	lying := observationbatch.Head{Height: 12}
	lying.BlockHash[0] = 99
	far := observationbatch.Head{Height: finalized + headAheadSlack + 1}
	near := observationbatch.Head{Height: finalized + 1}
	checked, unchecked, refused, err := headsOnChain(rpc, []observationbatch.Head{good, lying, far, near}, finalized)
	if err != nil {
		t.Fatal(err)
	}
	if len(checked) != 1 || checked[0].Height != 10 || unchecked != 1 || refused != 2 {
		t.Fatalf("checked=%d unchecked=%d refused=%d", len(checked), unchecked, refused)
	}
}

// A chain that cannot be read is an error, never a silent pass.
func TestAChainThatIsDownIsAnErrorNotAPass(t *testing.T) {
	srv := chainServer(t, true)
	defer srv.Close()
	h := observationbatch.Head{Height: 10}
	if _, _, _, err := headsOnChain(queueregistry.NewHTTPRPC(srv.URL), []observationbatch.Head{h}, 100); err == nil {
		t.Fatal("a chain that is down passed the heads")
	}
}
