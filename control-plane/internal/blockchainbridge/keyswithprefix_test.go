package blockchainbridge

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A node chooses its pages: ones that leave the prefix, stand still or never
// end are refused.
func TestKeysWithPrefixRefusesAHostileNode(t *testing.T) {
	const prefix = "0xaabb"
	for name, page := range map[string]func(call int) []string{
		"outside the prefix": func(int) []string { return []string{"0xcc01"} },
		"not moving forward": func(int) []string { return numberedKeys(prefix, 0) },
		"never ending":       func(call int) []string { return numberedKeys(prefix, call) },
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					ID json.RawMessage `json:"id"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				result, _ := json.Marshal(page(calls))
				calls++
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, result)
			}))
			defer srv.Close()
			client, err := NewRPCClient(srv.URL, srv.Client())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.KeysWithPrefix(context.Background(), prefix, "0x"+strings.Repeat("00", 32)); err == nil {
				t.Fatal("the node's keys were accepted")
			}
			if calls > maxPrefixKeys/maxProviderKeysPerPage {
				t.Fatalf("asked %d pages", calls)
			}
		})
	}
}

// numberedKeys is a full page of increasing keys under prefix.
func numberedKeys(prefix string, page int) []string {
	keys := make([]string, maxProviderKeysPerPage)
	for i := range keys {
		keys[i] = fmt.Sprintf("%s%08x", prefix, page*maxProviderKeysPerPage+i)
	}
	return keys
}
