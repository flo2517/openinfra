package networkvalidator

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
)

func TestRoundDerivation(t *testing.T) {
	cases := []struct {
		name   string
		length RoundLength
		block  uint64
		want   uint64
	}{
		{"first block of round zero", 100, 0, 0},
		{"last block of round zero", 100, 99, 0},
		{"first block of round one", 100, 100, 1},
		{"large block number", 100, 12345, 123},
		{"zero length falls back to default", 0, 250, DefaultRoundLengthBlocks / DefaultRoundLengthBlocks * 2}, // 250/100=2
		{"custom short length", 10, 25, 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.length.Round(c.block); got != c.want {
				t.Fatalf("Round(%d) with length %d = %d, want %d", c.block, c.length, got, c.want)
			}
		})
	}
}

func TestZeroRoundLengthMatchesExplicitDefault(t *testing.T) {
	var zero RoundLength
	explicit := RoundLength(DefaultRoundLengthBlocks)
	for _, block := range []uint64{0, 1, 99, 100, 999999} {
		if zero.Round(block) != explicit.Round(block) {
			t.Fatalf("Round(%d): zero-value length diverged from explicit default (%d vs %d)", block, zero.Round(block), explicit.Round(block))
		}
	}
}

// TestRoundAgreesWithRuntimeAtEveryBoundary is the daemon half of the
// agreement ADR-047 §1 (issue #240) makes load-bearing: the pallet now
// derives `current_round() = block_number / RoundLength` and rejects any
// evidence whose round does not match, so the daemon's derivation must
// return the same round at and across every boundary block. The table is
// the same one the runtime side pins in
// blockchain/pallets/network-validator/src/tests.rs
// (current_round_is_block_number_divided_by_round_length_at_every_boundary)
// and blockchain/runtime/src/lib.rs
// (network_validator_rounds_are_block_number_divided_by_round_length).
func TestRoundAgreesWithRuntimeAtEveryBoundary(t *testing.T) {
	length := RoundLength(DefaultRoundLengthBlocks)
	cases := []struct {
		block uint64
		want  uint64
	}{
		{0, 0},
		{1, 0},
		{99, 0},
		{100, 1},
		{101, 1},
		{199, 1},
		{200, 2},
		{12_345, 123},
		{999_999, 9_999},
	}
	for _, c := range cases {
		if got := length.Round(c.block); got != c.want {
			t.Fatalf("Round(%d) with length %d = %d, want %d -- daemon and runtime would disagree on the round", c.block, length, got, c.want)
		}
	}
}

// fakeRoundLengthChain answers the two runtime API calls
// ResolveRoundLength makes through blockchainbridge: either a chain whose
// metadata carries the given RoundLength, or one that fails every call
// (a pre-upgrade chain, an unreachable node).
type fakeRoundLengthChain struct {
	roundLength uint64
	fail        bool
}

func (f *fakeRoundLengthChain) handler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     uint64          `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	body, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	response := map[string]any{"jsonrpc": "2.0", "id": req.ID}
	if f.fail {
		response["error"] = map[string]any{"code": -32000, "message": "fake chain has no metadata API"}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
		return
	}
	var params []string
	_ = json.Unmarshal(req.Params, &params)
	runtimeAPI := ""
	if len(params) >= 1 {
		runtimeAPI = params[0]
	}
	var result string
	switch runtimeAPI {
	case "Metadata_metadata_versions":
		// [16, 15, 14]: compact count + one little-endian u32 each.
		encoded := []byte{3 << 2, 16, 0, 0, 0, 15, 0, 0, 0, 14, 0, 0, 0}
		result = "0x" + hex.EncodeToString(encoded)
	case "Metadata_metadata_at_version":
		blob := minimalRoundLengthMetadata(f.roundLength)
		// Option<OpaqueMetadata> = Some(compact length + prefixed blob).
		encoded := append([]byte{1}, byte(len(blob))<<2)
		encoded = append(encoded, blob...)
		result = "0x" + hex.EncodeToString(encoded)
	default:
		http.Error(w, "unexpected runtime API "+runtimeAPI, http.StatusBadRequest)
		return
	}
	response["result"] = result
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

// minimalRoundLengthMetadata builds the smallest metadata payload that
// satisfies blockchainbridge's reader: one u64 primitive in the type
// registry, and the NetworkValidator pallet exposing RoundLength (plus
// the magic/version prefix). Kept independent of the blockchainbridge
// test fixtures on purpose -- this test exercises the daemon-side wiring
// (ResolveRoundLength), not the parser itself.
func minimalRoundLengthMetadata(roundLength uint64) []byte {
	var payload []byte
	// --- types: PortableRegistry with one entry (id 0: u64) ---
	payload = append(payload, 1<<2) // count: 1
	payload = append(payload, 0<<2) // entry id: 0
	payload = append(payload, 0)    // path: empty segments
	payload = append(payload, 0)    // no type params
	payload = append(payload, 5, 6) // TypeDef::Primitive, u64 sub-tag
	payload = append(payload, 0)    // no docs
	// --- pallets: one, "NetworkValidator" ---
	payload = append(payload, 1<<2) // count: 1
	payload = append(payload, byte(len("NetworkValidator"))<<2)
	payload = append(payload, "NetworkValidator"...)
	payload = append(payload, 0) // storage: None
	payload = append(payload, 0) // calls: None
	payload = append(payload, 0) // event: None
	payload = append(payload, 1<<2)
	payload = append(payload, byte(len("RoundLength"))<<2)
	payload = append(payload, "RoundLength"...)
	payload = append(payload, 0) // type id: 0 (the u64 above)
	payload = append(payload, byte(8)<<2)
	value := make([]byte, 8)
	binary.LittleEndian.PutUint64(value, roundLength)
	payload = append(payload, value...)
	payload = append(payload, 0)  // constant docs: none
	payload = append(payload, 0)  // error: None
	payload = append(payload, 16) // pallet index
	// --- prefix: magic + version byte ---
	out := append([]byte{0x6d, 0x65, 0x74, 0x61}, 16)
	return append(out, payload...)
}

func startRoundLengthChain(t *testing.T, fake *fakeRoundLengthChain) *blockchainbridge.RPCClient {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(fake.handler))
	t.Cleanup(server.Close)
	client, err := blockchainbridge.NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatalf("new RPC client: %v", err)
	}
	return client
}

// TestResolveRoundLengthAdoptsTheChainsValue: when the chain's metadata
// carries a RoundLength, the daemon uses exactly that value -- not its
// own default. 250 (not 100) is deliberate: a value the fallback could
// never produce.
func TestResolveRoundLengthAdoptsTheChainsValue(t *testing.T) {
	client := startRoundLengthChain(t, &fakeRoundLengthChain{roundLength: 250})
	got, err := ResolveRoundLength(context.Background(), client)
	if err != nil {
		t.Fatalf("ResolveRoundLength: %v", err)
	}
	if got != RoundLength(250) {
		t.Fatalf("ResolveRoundLength = %d, want 250 (the chain's value)", got)
	}
	// And the derived rounds follow the adopted length.
	if RoundLength(250).Round(250*3+5) != 3 {
		t.Fatalf("Round(%d) with adopted length %d = %d, want 3", 250*3+5, got, RoundLength(250).Round(250*3+5))
	}
}

// TestResolveRoundLengthFallsBackToTheDefaultOnFailure: a chain whose
// metadata cannot be read (pre-upgrade chain, unreachable node) must not
// stop the daemon -- it falls back to DefaultRoundLengthBlocks, which is
// also the value the runtime constant ships with -- but the error must
// come back so the caller can warn loudly. See DefaultRoundLengthBlocks'
// doc comment for why the fallback is safe on both kinds of chain.
func TestResolveRoundLengthFallsBackToTheDefaultOnFailure(t *testing.T) {
	client := startRoundLengthChain(t, &fakeRoundLengthChain{fail: true})
	got, err := ResolveRoundLength(context.Background(), client)
	if err == nil {
		t.Fatal("ResolveRoundLength on a failing chain: want an error, got nil -- the caller must be able to warn")
	}
	if got != RoundLength(DefaultRoundLengthBlocks) {
		t.Fatalf("ResolveRoundLength on failure = %d, want the documented fallback %d", got, DefaultRoundLengthBlocks)
	}
}
