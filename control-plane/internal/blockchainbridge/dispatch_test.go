package blockchainbridge

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"
)

// fateChain serves a finalized chain of height 5. Block 3 holds body, the
// account's finalized nonce is nonce, and every block's System.Events is events.
func fateChain(t *testing.T, body []string, nonce uint32, events []byte) *RPCClient {
	t.Helper()
	hashAt := func(n uint64) string { return fmt.Sprintf("0x%064x", n) }
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params []any           `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var result any
		switch req.Method {
		case "chain_getFinalizedHead":
			result = hashAt(5)
		case "chain_getBlockHash":
			result = hashAt(uint64(req.Params[0].(float64)))
		case "chain_getHeader":
			n, _ := strconv.ParseUint(strings.TrimPrefix(req.Params[0].(string), "0x"), 16, 64)
			result = map[string]any{"number": fmt.Sprintf("0x%x", n), "parentHash": hashAt(0)}
		case "chain_getBlock":
			extrinsics := []string{}
			if req.Params[0] == hashAt(3) {
				extrinsics = body
			}
			result = map[string]any{"block": map[string]any{
				"header":     map[string]any{"number": "0x3", "parentHash": hashAt(2)},
				"extrinsics": extrinsics,
			}}
		case "system_accountNextIndex":
			result = uint64(0)
		case "state_getStorage":
			if req.Params[0] == systemEventsStorageKey() {
				result = "0x" + hex.EncodeToString(events)
			} else {
				result = "0x" + hex.EncodeToString(binary.LittleEndian.AppendUint32(nil, nonce))
			}
		default:
			t.Errorf("unexpected RPC method %q", req.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	t.Cleanup(server.Close)
	rpc, err := NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	return rpc
}

// failedEvents is one ExtrinsicFailed record for the extrinsic at index, with a
// module error.
func failedEvents(index uint32, pallet, code byte) []byte {
	events := binary.LittleEndian.AppendUint32([]byte{0x04, 0x00}, index)
	return append(events, 0x00, 0x01, dispatchErrorModule, pallet, code, 0, 0, 0)
}

func awaitFate(t *testing.T, rpc *RPCClient, extrinsic []byte) (bool, error) {
	t.Helper()
	v := &verifier{rpc: rpc, opts: VerifyProviderOptions{PollInterval: time.Millisecond}}
	signer := &Registrar{rpc: rpc}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	submission := pendingSubmission{hash: blake2b.Sum256(extrinsic), nonce: 0, anchor: 1}
	never := func(context.Context) (bool, error) { return false, nil }
	return v.awaitSubmission(ctx, "vote", signer, submission, never)
}

func TestAwaitSubmissionReportsAnEvictedExtrinsicAtOnce(t *testing.T) {
	// The nonce moved past ours and no block holds our extrinsic.
	ok, err := awaitFate(t, fateChain(t, []string{"0x0102"}, 1, nil), []byte{9, 9})
	if ok || !errors.Is(err, errEvicted) {
		t.Fatalf("ok=%v err=%v; want errEvicted", ok, err)
	}
}

func TestAwaitSubmissionReportsTheDispatchError(t *testing.T) {
	// Ours is the second extrinsic of block 3 and failed with Governance's
	// seventh error.
	rpc := fateChain(t, []string{"0x0102", "0x0909"}, 1, failedEvents(1, governancePalletIndex, 6))
	ok, err := awaitFate(t, rpc, []byte{9, 9})
	var failure *dispatchFailure
	if ok || !errors.As(err, &failure) {
		t.Fatalf("ok=%v err=%v; want a dispatch failure", ok, err)
	}
	if want := "included in block 3 and failed: Governance.VotingClosed"; failure.Error() != want {
		t.Fatalf("error = %q, want %q", failure.Error(), want)
	}
}

func TestFindDispatchFailureIgnoresOtherExtrinsics(t *testing.T) {
	if failure := findDispatchFailure(failedEvents(2, 21, 6), 1); failure != nil {
		t.Fatalf("reported %v for another extrinsic's failure", failure)
	}
}

func TestErrorNamesFollowThePallets(t *testing.T) {
	for pallet, want := range map[string][]string{
		"governance":  governanceErrorNames,
		"escrow":      escrowErrorNames,
		"rewards":     rewardsErrorNames,
		"authorities": authoritiesErrorNames,
	} {
		t.Run(pallet, func(t *testing.T) {
			source, err := os.ReadFile("../../../blockchain/pallets/" + pallet + "/src/lib.rs")
			if err != nil {
				t.Skipf("pallet source not available: %v", err)
			}
			_, body, found := strings.Cut(string(source), "pub enum Error<T> {")
			if !found {
				t.Fatal("the pallet has no Error enum")
			}
			body, _, _ = strings.Cut(body, "\n    }")
			var names []string
			for _, match := range regexp.MustCompile(`(?m)^\s+([A-Z]\w+),`).FindAllStringSubmatch(body, -1) {
				names = append(names, match[1])
			}
			if !slices.Equal(names, want) {
				t.Fatalf("pallet errors %v\ndiffer from the names here %v", names, want)
			}
		})
	}
}
