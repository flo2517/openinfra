package blockchainbridge

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRoundValidatorsStorageKeyMatchesTheRuntimeGoldenFixture(t *testing.T) {
	const fixtureRound = uint64(7) // golden_fixtures.rs ROUND_SEED_FIXTURE_ROUND
	want, err := os.ReadFile(filepath.Join(filepath.Dir(roundSeedFixturePath(t)), "round_validators_storage_key.bin"))
	if err != nil {
		t.Fatalf("read the RoundValidators golden fixture: %v", err)
	}
	got := strings.TrimPrefix(roundValidatorsStorageKey(fixtureRound), "0x")
	if got != hex.EncodeToString(want) {
		t.Fatalf("key = %s, fixture = %x -- the key recipe drifted", got, want)
	}
}

func TestCommitteeCandidatesAtPrefersTheRoundSet(t *testing.T) {
	stored := [32]byte{1}
	live := [32]byte{2}
	encode := func(account [32]byte) string {
		return "0x04" + hex.EncodeToString(account[:]) // compact length 1
	}
	values := map[string]string{
		networkValidatorStorageKey("ActiveValidatorSet"): encode(live),
		roundValidatorsStorageKey(7):                     encode(stored),
	}
	failKey := roundValidatorsStorageKey(9)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     uint64   `json:"id"`
			Params []string `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode request: %v", err)
			return
		}
		response := map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": nil}
		if request.Params[0] == failKey {
			response = map[string]any{"jsonrpc": "2.0", "id": request.ID, "error": map[string]any{"code": -32000, "message": "boom"}}
		} else if value, ok := values[request.Params[0]]; ok {
			response["result"] = value
		}
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()
	client, err := NewRPCClient(server.URL, nil)
	if err != nil {
		t.Fatalf("client: %v", err)
	}

	for round, want := range map[uint64][32]byte{7: stored, 8: live} {
		got, err := client.CommitteeCandidatesAt(context.Background(), "0x00", round)
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		if !reflect.DeepEqual(got, [][32]byte{want}) {
			t.Fatalf("round %d: candidates = %x, want %x", round, got, want)
		}
	}
	if _, err := client.CommitteeCandidatesAt(context.Background(), "0x00", 9); err == nil {
		t.Fatal("a failed read must not fall back to the live set")
	}
}
