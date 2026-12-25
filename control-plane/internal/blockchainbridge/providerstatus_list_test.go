package blockchainbridge

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

type listRequest struct {
	ID     uint64 `json:"id"`
	Method string `json:"method"`
	Params []any  `json:"params"`
}

// listNode answers the calls of FinalizedLiveList from fixed data: one finalized head with the given number,
// the account keys of the Providers prefix, and the storage values by key. A key without a value is null.
func listNode(t *testing.T, head, number string, accountKeys []string, values map[string][]byte) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request: %v", err)
			return
		}
		single := bytes.TrimSpace(body)[0] != '['
		var requests []listRequest
		if single {
			var one listRequest
			if err := json.Unmarshal(body, &one); err != nil {
				t.Errorf("decode request: %v", err)
				return
			}
			requests = []listRequest{one}
		} else if err := json.Unmarshal(body, &requests); err != nil {
			t.Errorf("decode batch: %v", err)
			return
		}
		responses := make([]map[string]any, 0, len(requests))
		for _, q := range requests {
			var result any
			switch q.Method {
			case "chain_getFinalizedHead":
				result = head
			case "chain_getHeader":
				result = map[string]any{"number": number, "parentHash": "0x00", "stateRoot": "0x00", "extrinsicsRoot": "0x00"}
			case "state_getKeysPaged":
				if q.Params[2] == nil {
					result = accountKeys
				} else {
					result = []string{}
				}
			case "state_getStorage":
				key, _ := q.Params[0].(string)
				if v, ok := values[key]; ok {
					result = "0x" + hex.EncodeToString(v)
				}
			default:
				t.Errorf("unexpected method %s", q.Method)
			}
			responses = append(responses, map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": result})
		}
		if single {
			_ = json.NewEncoder(w).Encode(responses[0])
		} else {
			_ = json.NewEncoder(w).Encode(responses)
		}
	}))
}

// Each live account's counter comes from the list read, with the head's number. Two live accounts with
// counters 3 and 0 sit either side of one account that is not live. A list that always reported counter 0 fails.
func TestFinalizedLiveListCarriesEachLiveAccountsCounterAndTheHeadNumber(t *testing.T) {
	var live3, live0, registered [32]byte
	live3[0], live0[0], registered[0] = 1, 2, 3
	values := map[string][]byte{
		providerStorageKey(live3):                 providerValue(live3, live3, ProviderStatusActive),
		providerStorageKey(registered):            providerValue(registered, registered, ProviderStatusRegistered),
		providerStorageKey(live0):                 providerValue(live0, live0, ProviderStatusVerified),
		mapStorageKey("Keys", "Rotations", live3): {3, 0, 0, 0},
	}
	prefix := providerRegistryKeysPrefix()
	var accountKeys []string
	for _, account := range [][32]byte{live3, registered, live0} {
		accountKeys = append(accountKeys, prefix+"00000000000000000000000000000000"+hex.EncodeToString(account[:]))
	}
	node := listNode(t, "0xhead", "0x2a", accountKeys, values)
	defer node.Close()
	client, err := NewRPCClient(node.URL, node.Client())
	if err != nil {
		t.Fatal(err)
	}
	list, err := client.FinalizedLiveList(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if list.Head != 42 {
		t.Fatalf("the head number must be 42, got %d", list.Head)
	}
	if len(list.Live) != 2 || list.Skipped != 0 {
		t.Fatalf("two live accounts and no skipped records, got %d live and %d skipped", len(list.Live), list.Skipped)
	}
	if _, ok := list.Live[registered]; ok {
		t.Fatal("an account that is not live must not be in the list")
	}
	if got := list.Live[live3].Rotations; got != 3 {
		t.Fatalf("the account with counter 3 must carry 3, got %d", got)
	}
	if got := list.Live[live0].Rotations; got != 0 {
		t.Fatalf("the account with no counter must carry 0, got %d", got)
	}
}
