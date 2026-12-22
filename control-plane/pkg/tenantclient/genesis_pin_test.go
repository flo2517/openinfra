package tenantclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The pinned client reads the node's genesis and refuses to sign when it differs
// from the pin; an unpinned client keeps the old behaviour (EF4).
func TestPinnedClientRefusesAnotherGenesis(t *testing.T) {
	node := [32]byte{0x11, 0x11}
	other := [32]byte{0x22, 0x22}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":"0x%x"}`, req.ID, node)
	}))
	defer srv.Close()
	client, err := NewClient(srv.URL, make([]byte, 32), http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if got, err := client.signingGenesis(ctx); err != nil || got != node {
		t.Fatalf("unpinned: got %x, %v", got, err)
	}
	client.PinGenesis(node)
	if got, err := client.signingGenesis(ctx); err != nil || got != node {
		t.Fatalf("pinned to the node's genesis: got %x, %v", got, err)
	}
	client.PinGenesis(other)
	if _, err := client.signingGenesis(ctx); err == nil {
		t.Fatal("a pin that differs from the node must refuse to sign")
	}
}
