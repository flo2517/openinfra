package blockchainbridge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func providerValue(owner, key [32]byte, status uint8) []byte {
	value := make([]byte, 0, 65)
	value = append(value, owner[:]...)
	value = append(value, key[:]...)
	return append(value, status)
}

func TestDecodeProviderRecordReadsTheStatusOfTheAccountsOwnRecord(t *testing.T) {
	var account [32]byte
	account[0] = 7
	record, err := decodeProviderRecord(account, nil, providerValue(account, account, ProviderStatusActive))
	if err != nil || record.Status != ProviderStatusActive || record.Key != account {
		t.Fatalf("want Active under the account, got %+v, %v", record, err)
	}
}

// ADR-049 Amendment 6: after a rotation the record names the present key, and
// only that one.
func TestDecodeProviderRecordFollowsARotatedKey(t *testing.T) {
	var account, present [32]byte
	account[0], present[0] = 7, 8
	record, err := decodeProviderRecord(account, present[:], providerValue(account, present, ProviderStatusActive))
	if err != nil || record.Key != present {
		t.Fatalf("want the present key, got %+v, %v", record, err)
	}
	if _, err := decodeProviderRecord(account, present[:], providerValue(account, account, ProviderStatusActive)); err == nil {
		t.Fatal("a public key the account no longer signs with must be refused")
	}
	if _, err := decodeProviderRecord(account, present[:31], providerValue(account, present, ProviderStatusActive)); err == nil {
		t.Fatal("a short current key must be refused")
	}
}

// KS3: a record whose owner or key fields are not the account is refused.
func TestDecodeProviderRecordRefusesAnOwnerOrKeyThatIsNotTheAccount(t *testing.T) {
	var account, other [32]byte
	account[0], other[0] = 7, 9
	if _, err := decodeProviderRecord(account, nil, providerValue(other, account, ProviderStatusActive)); err == nil {
		t.Fatal("an owner that is not the account must be refused")
	}
	if _, err := decodeProviderRecord(account, nil, providerValue(account, other, ProviderStatusActive)); err == nil {
		t.Fatal("a public key that is not the account must be refused")
	}
}

func TestDecodeProviderRecordRefusesAWrongLength(t *testing.T) {
	var account [32]byte
	if _, err := decodeProviderRecord(account, nil, make([]byte, 64)); err == nil {
		t.Fatal("a short value must be refused")
	}
}

// KS5: one bad record among good ones is skipped and counted; the good ones
// are still returned.
func TestOneBadProviderRecordIsSkippedAndTheRestAreKept(t *testing.T) {
	var good1, good2, bad [32]byte
	good1[0], good2[0], bad[0] = 1, 2, 3
	var other [32]byte
	other[0] = 9
	accounts := [][32]byte{good1, bad, good2}
	values := [][]byte{
		providerValue(good1, good1, ProviderStatusActive),
		providerValue(other, bad, ProviderStatusActive), // owner is not the account
		providerValue(good2, good2, ProviderStatusVerified),
	}
	live, skipped := liveProvidersFromValues(accounts, make([][]byte, len(accounts)), values)
	if skipped != 1 {
		t.Fatalf("want 1 skipped record, got %d", skipped)
	}
	if live[good1].Status != ProviderStatusActive || live[good2].Status != ProviderStatusVerified || len(live) != 2 {
		t.Fatalf("the good providers must be kept, got %v", live)
	}
}

// KS6: only Verified and Active providers are kept; Registered, Suspended and
// absent accounts are not.
func TestOnlyLiveProvidersAreKept(t *testing.T) {
	var registered, suspended, absent, active [32]byte
	registered[0], suspended[0], absent[0], active[0] = 1, 2, 3, 4
	accounts := [][32]byte{registered, suspended, absent, active}
	values := [][]byte{
		providerValue(registered, registered, ProviderStatusRegistered),
		providerValue(suspended, suspended, ProviderStatusSuspended),
		nil,
		providerValue(active, active, ProviderStatusActive),
	}
	live, skipped := liveProvidersFromValues(accounts, make([][]byte, len(accounts)), values)
	if skipped != 0 || len(live) != 1 || live[active].Status != ProviderStatusActive {
		t.Fatalf("only the Active provider must be kept, got %v (skipped %d)", live, skipped)
	}
}

// KS6: several keys cost one HTTP request, not one per key.
func TestBatchStorageReadsManyKeysInOneRequest(t *testing.T) {
	requests := 0
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		var batch []struct {
			ID     uint64 `json:"id"`
			Params []any  `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			t.Errorf("decode batch: %v", err)
		}
		out := make([]map[string]any, 0, len(batch))
		for i, item := range batch {
			result := any(nil)
			if i%2 == 0 {
				result = "0x0102"
			}
			out = append(out, map[string]any{"jsonrpc": "2.0", "id": item.ID, "result": result})
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer node.Close()
	client, err := NewRPCClient(node.URL, node.Client())
	if err != nil {
		t.Fatal(err)
	}
	values, err := client.batchStorage(context.Background(), []string{"0xa", "0xb", "0xc"}, "0xhead")
	if err != nil {
		t.Fatal(err)
	}
	if requests != 1 {
		t.Fatalf("three keys must cost one request, got %d", requests)
	}
	if values[0] == nil || values[1] != nil || values[2] == nil {
		t.Fatalf("each key must return its own value or nil, got %v", values)
	}
}
