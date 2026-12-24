package blockchainbridge

// ADR-047 §2 (issue #231, owner review PR #308): the RoundSeed read path
// is pinned on both sides of the workspace boundary.
//
// The storage KEY is pinned against the committed golden fixture
// provider-agent/crates/agent-chain/testdata/runtime-fixtures/
// round_seed_storage_key.bin -- the same bytes blockchain/runtime/src/
// golden_fixtures.rs regenerates from the REAL runtime declarations
// (twox128("NetworkValidator") ++ twox128("RoundSeed") ++
// Twox64Concat(le64(round)) ++ le64(round)), with the names and hasher
// tied to the declarations by that file's line-scan. This is #307's
// two-sided fixture discipline extended to the bridge's RoundSeed read:
// a drift in EITHER the runtime's declarations or this package's key
// construction fails a test instead of silently reading the wrong slot.
//
// The READ path (RoundSeedAt / FinalizedRoundSeed) is pinned against a
// fake JSON-RPC chain: found -> the seed; absent -> (nil, nil), the
// chain's own pre-§2 fallback state; a malformed value or an RPC failure
// -> an error (unknown is never confused with absent).

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// roundSeedFixturePath locates the committed fixture from this test
// file's own location -- the same cross-directory convention the version
// drift tests and tenantclient's golden_fixture_test.go use; a checkout
// without the sibling workspace fails loudly, never skips silently.
func roundSeedFixturePath(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	repoRoot := filepath.Join(filepath.Dir(thisFile), "..", "..", "..")
	return filepath.Join(repoRoot, "provider-agent", "crates", "agent-chain",
		"testdata", "runtime-fixtures", "round_seed_storage_key.bin")
}

// TestRoundSeedStorageKeyMatchesTheRuntimeGoldenFixture compares this
// package's key construction against the bytes the REAL runtime produces
// for the same round (fixture round 7, golden_fixtures.rs's
// ROUND_SEED_FIXTURE_ROUND). One byte of drift on either side -- a
// renamed pallet or storage item, a changed hasher, a wrong round
// encoding -- fails here.
func TestRoundSeedStorageKeyMatchesTheRuntimeGoldenFixture(t *testing.T) {
	const fixtureRound = uint64(7) // golden_fixtures.rs ROUND_SEED_FIXTURE_ROUND

	committed, err := os.ReadFile(roundSeedFixturePath(t))
	if err != nil {
		t.Fatalf("read the RoundSeed golden fixture: %v", err)
	}
	got, err := hex.DecodeString(strings.TrimPrefix(roundSeedStorageKey(fixtureRound), "0x"))
	if err != nil {
		t.Fatalf("the generated key is not hex: %v", err)
	}
	if len(got) != len(committed) {
		t.Fatalf("key length = %d, fixture = %d -- the key recipe drifted (got %x, want %x)",
			len(got), len(committed), got, committed)
	}
	for i := range got {
		if got[i] != committed[i] {
			t.Fatalf("key byte %d = %02x, fixture = %02x -- the key recipe drifted (full got %x, want %x)",
				i, got[i], committed[i], got, committed)
		}
	}
}

// roundSeedFakeChain is a minimal JSON-RPC fake for the RoundSeed read:
// state_getStorage answers from a key -> value map (missing key = null =
// absent, like a real chain's empty slot), chain_getFinalizedHead answers
// a fixed head, and a reserved key triggers an RPC error. It records the
// keys and block hashes it was asked for, so tests can prove the read
// path used the pinned key and the finalized head.
type roundSeedFakeChain struct {
	mu          sync.Mutex
	storage     map[string]string
	finalized   string
	errorKey    string
	askedKeys   []string
	askedBlocks []string
}

func (f *roundSeedFakeChain) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			JSONRPC string            `json:"jsonrpc"`
			ID      uint64            `json:"id"`
			Method  string            `json:"method"`
			Params  []json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode RPC request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch request.Method {
		case "system_accountNextIndex":
			writeRPC(t, w, request.ID, uint64(0), nil)
			return
		case "state_getStorage":
			var key, blockHash string
			if len(request.Params) >= 2 {
				_ = json.Unmarshal(request.Params[0], &key)
				_ = json.Unmarshal(request.Params[1], &blockHash)
			}
			f.mu.Lock()
			f.askedKeys = append(f.askedKeys, key)
			f.askedBlocks = append(f.askedBlocks, blockHash)
			value, found := f.storage[key]
			f.mu.Unlock()
			if f.errorKey != "" && key == f.errorKey {
				writeRPC(t, w, request.ID, nil, &RPCError{Code: -32000, Message: "fake chain failure"})
				return
			}
			if !found {
				writeRPC(t, w, request.ID, nil, nil) // null = absent slot
				return
			}
			writeRPC(t, w, request.ID, value, nil)
		case "chain_getFinalizedHead":
			f.mu.Lock()
			head := f.finalized
			f.mu.Unlock()
			writeRPC(t, w, request.ID, head, nil)
		default:
			writeRPC(t, w, request.ID, nil, &RPCError{Code: -32601, Message: "method not found: " + request.Method})
		}
	})
}

func writeRPC(t *testing.T, w http.ResponseWriter, id uint64, result any, rpcErr *RPCError) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	envelope := map[string]any{"jsonrpc": "2.0", "id": id}
	if rpcErr != nil {
		envelope["error"] = rpcErr
	} else {
		envelope["result"] = result
	}
	if err := json.NewEncoder(w).Encode(envelope); err != nil {
		t.Errorf("encode RPC response: %v", err)
	}
}

func newRoundSeedTestClient(t *testing.T, fake *roundSeedFakeChain) *RPCClient {
	t.Helper()
	server := httptest.NewServer(fake.handler(t))
	t.Cleanup(server.Close)
	client, err := NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatalf("configure RPC client: %v", err)
	}
	return client
}

func TestRoundSeedAtReadsTheSeedAndDistinguishesAbsentFromFailed(t *testing.T) {
	const head = "0xhead"
	seed := sequenceSeed()
	seedKey := roundSeedStorageKey(42)

	fake := &roundSeedFakeChain{
		finalized: head,
		// Round 42 carries a seed; round 43's slot is empty (absent);
		// round 44's slot holds a malformed (31-byte) value; round 99's
		// read fails at the RPC level (unknown, not absent).
		storage: map[string]string{
			seedKey:                 "0x" + hex.EncodeToString(seed[:]),
			roundSeedStorageKey(44): "0x" + hex.EncodeToString(make([]byte, 31)),
		},
		errorKey: roundSeedStorageKey(99),
	}
	client := newRoundSeedTestClient(t, fake)
	ctx := context.Background()

	// Found: the seed comes back, read with the PINNED key at the head
	// the caller passed.
	got, err := client.RoundSeedAt(ctx, head, 42)
	if err != nil {
		t.Fatalf("RoundSeedAt(42): %v", err)
	}
	if got == nil || *got != seed {
		t.Fatalf("RoundSeedAt(42) = %v, want the stored seed %x", got, seed)
	}

	// Absent: (nil, nil) -- the chain's own pre-§2 fallback state (round
	// 0; the round in progress at the mechanism's upgrade), NOT an error.
	got, err = client.RoundSeedAt(ctx, head, 43)
	if err != nil {
		t.Fatalf("RoundSeedAt(43) on an empty slot must not fail: %v", err)
	}
	if got != nil {
		t.Fatalf("RoundSeedAt(43) = %v, want nil for an unseeded round", got)
	}

	// Malformed value: an error, never a silently truncated seed.
	if _, err := client.RoundSeedAt(ctx, head, 44); err == nil {
		t.Fatal("RoundSeedAt(44) on a 31-byte value must fail (the seed is a 32-byte block hash)")
	}

	// RPC failure: an error -- unknown is not absent.
	if _, err := client.RoundSeedAt(ctx, head, 99); err == nil {
		t.Fatal("RoundSeedAt on a failing chain must return an error")
	}

	// The read path used the pinned key and the caller's head.
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.askedKeys) == 0 || fake.askedKeys[0] != seedKey {
		t.Fatalf("state_getStorage was asked for %v, want the pinned key %s first", fake.askedKeys, seedKey)
	}
	if fake.askedBlocks[0] != head {
		t.Fatalf("state_getStorage was asked at block %q, want the caller's head %q", fake.askedBlocks[0], head)
	}
}

func TestFinalizedRoundSeedResolvesTheHead(t *testing.T) {
	const head = "0xfinalized"
	seed := sequenceSeed()

	fake := &roundSeedFakeChain{
		finalized: head,
		storage:   map[string]string{roundSeedStorageKey(7): "0x" + hex.EncodeToString(seed[:])},
	}
	client := newRoundSeedTestClient(t, fake)

	got, err := client.FinalizedRoundSeed(context.Background(), 7)
	if err != nil {
		t.Fatalf("FinalizedRoundSeed(7): %v", err)
	}
	if got == nil || *got != seed {
		t.Fatalf("FinalizedRoundSeed(7) = %v, want the stored seed", got)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.askedBlocks) == 0 || fake.askedBlocks[0] != head {
		t.Fatalf("the seed was read at block %v, want the resolved finalized head %q", fake.askedBlocks, head)
	}
}
