package blockchainbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestEncodeSettleProviderRewardCallLayout(t *testing.T) {
	got := EncodeSettleProviderRewardCall(0x0102030405060708)
	want := []byte{rewardsPalletIndex, settleProviderRewardCallIndex, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01}
	if !bytes.Equal(got, want) {
		t.Fatalf("settle_provider_reward encoding = %x, want %x", got, want)
	}
}

func TestEncodeReleasePayoutCallLayout(t *testing.T) {
	want := []byte{17, 10, 7, 0, 0, 0, 0, 0, 0, 0}
	if got := EncodeReleasePayoutCall(7); !bytes.Equal(got, want) {
		t.Fatalf("release_payout encoding = %x, want %x", got, want)
	}
}

// The payout is found by the event's index and field order, so both are pinned
// to the pallet's source.
func TestPayoutReleasedFollowsThePallet(t *testing.T) {
	source, err := os.ReadFile("../../../blockchain/pallets/escrow/src/lib.rs")
	if err != nil {
		t.Skipf("pallet source not available: %v", err)
	}
	_, body, found := strings.Cut(string(source), "pub enum Event<T: Config> {")
	if !found {
		t.Fatal("pallet-escrow has no Event enum")
	}
	body, _, _ = strings.Cut(body, "\n    }")
	variants := regexp.MustCompile(`(?m)^        ([A-Z]\w+) \{([^}]*)\}`).FindAllStringSubmatch(body, -1)
	if len(variants) <= payoutReleasedEventIndex || variants[payoutReleasedEventIndex][1] != "PayoutReleased" {
		t.Fatalf("PayoutReleased is not event %d of pallet-escrow", payoutReleasedEventIndex)
	}
	var fields []string
	for _, match := range regexp.MustCompile(`(?m)^\s+(\w+):`).FindAllStringSubmatch(variants[payoutReleasedEventIndex][2], -1) {
		fields = append(fields, match[1])
	}
	if want := []string{"lease_id", "provider", "amount"}; !slices.Equal(fields, want) {
		t.Fatalf("PayoutReleased fields are %v, want %v", fields, want)
	}
}

// payoutChain serves finalized blocks 1 to 5. Block 3 holds events, and the
// provider's free balance goes from before to after in it. feeRate is the raw
// Escrow.FeeBasisPoints before the payout, or nil when it was never written.
func payoutChain(t *testing.T, events []byte, before, after uint64, feeRate any) *RPCClient {
	t.Helper()
	hashAt := func(n uint64) string { return fmt.Sprintf("0x%064x", n) }
	account := func(free uint64) string {
		return "0x" + hex.EncodeToString(binary.LittleEndian.AppendUint64(make([]byte, 16), free))
	}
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
		case "chain_getHeader":
			result = map[string]any{"number": "0x5", "parentHash": hashAt(4)}
		case "chain_getBlockHash":
			result = hashAt(uint64(req.Params[0].(float64)))
		case "system_accountNextIndex":
			result = uint64(0)
		case "state_getStorage":
			atPayout := req.Params[1] == hashAt(3)
			switch {
			case req.Params[0] == systemEventsStorageKey() && atPayout:
				result = "0x" + hex.EncodeToString(events)
			case req.Params[0] == systemEventsStorageKey():
				result = "0x00"
			case req.Params[0] == escrowFeeBasisPointsStorageKey() && req.Params[1] == hashAt(2):
				result = feeRate
			case atPayout:
				result = account(after)
			case req.Params[1] == hashAt(2):
				result = account(before)
			default:
				t.Errorf("balance read at an unexpected block %v", req.Params[1])
			}
		default:
			t.Errorf("unexpected RPC method %q", req.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	t.Cleanup(server.Close)
	client, err := NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestFinalizedPayoutReadsTheAmountAndTheCredit(t *testing.T) {
	provider, other := [32]byte{1, 2, 3}, [32]byte{9}
	released := func(lease uint64, who [32]byte, amount uint64) []byte {
		event := binary.LittleEndian.AppendUint64([]byte{0, 1, 0, 0, 0, escrowPalletIndex, payoutReleasedEventIndex}, lease)
		return binary.LittleEndian.AppendUint64(append(event, who[:]...), amount)
	}
	fee := func(who [32]byte, paid uint64) []byte {
		event := append([]byte{0, 1, 0, 0, 0, transactionPaymentPalletIndex, transactionFeePaidEventIndex}, who[:]...)
		return binary.LittleEndian.AppendUint64(binary.LittleEndian.AppendUint64(event, paid), 0)
	}
	payout := released(7, provider, 48)
	cases := []struct {
		name          string
		events        []byte
		from          uint64
		before, after uint64
		feeRate       any
		want          Payout
		found         bool
	}{
		{"sent by someone else", slices.Concat(payout, fee(other, 5)), 1, 100, 148, nil, Payout{3, 48, 0, 48}, true},
		{"sent by the provider, which paid a fee", slices.Concat(payout, fee(provider, 5)), 1, 100, 143, nil, Payout{3, 48, 0, 48}, true},
		{"an event without the money", payout, 1, 100, 100, nil, Payout{3, 48, 0, 0}, true},
		{"the default rate, rounded down", released(7, provider, 199), 1, 100, 298, nil, Payout{3, 199, 1, 198}, true},
		{"a rate set on chain", released(7, provider, 48), 1, 100, 139, "0xd007", Payout{3, 48, 9, 39}, true},
		{"a rate set to zero", released(7, provider, 199), 1, 100, 299, "0x0000", Payout{3, 199, 0, 199}, true},
		{"another lease", released(8, provider, 48), 1, 100, 148, nil, Payout{}, false},
		{"another provider", released(7, other, 48), 1, 100, 148, nil, Payout{}, false},
		{"before the first block looked at", payout, 4, 100, 148, nil, Payout{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, found, err := FinalizedPayout(context.Background(), payoutChain(t, tc.events, tc.before, tc.after, tc.feeRate), 7, provider, tc.from)
			if err != nil || found != tc.found || got != tc.want {
				t.Fatalf("payout = %+v, found = %v, err = %v; want %+v, %v", got, found, err, tc.want, tc.found)
			}
		})
	}
}

func TestDefaultEscrowFeeFollowsThePallet(t *testing.T) {
	source, err := os.ReadFile("../../../blockchain/pallets/escrow/src/lib.rs")
	if err != nil {
		t.Skipf("pallet source not available: %v", err)
	}
	match := regexp.MustCompile(`fn DefaultFeeBasisPoints<T: Config>\(\) -> u16 \{\s*([\d_]+)`).FindSubmatch(source)
	if match == nil || string(match[1]) != fmt.Sprint(defaultEscrowFeeBasisPoints) {
		t.Fatalf("pallet-escrow's DefaultFeeBasisPoints is %q, want %d", match, defaultEscrowFeeBasisPoints)
	}
}

// request_unbond is pinned to the pallet's own source, and a bond's value is described or refused, never guessed.
func TestRequestUnbondCallAndBondDescription(t *testing.T) {
	source, err := os.ReadFile("../../../blockchain/pallets/provider-registry/src/lib.rs")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`#\[pallet::call_index\(4\)\]\s*#\[pallet::weight\([^\n]*\)\]\s*pub fn request_unbond\(`).Match(source) {
		t.Fatal("request_unbond is no longer call 4 of the provider registry")
	}
	if call := EncodeRequestUnbondCall(); !bytes.Equal(call, []byte{10, 4}) {
		t.Fatalf("call = %x", call)
	}
	for _, tc := range []struct {
		value []byte
		want  string
	}{
		{[]byte{5, 0, 0, 0, 0, 0, 0, 0, 0}, "active:5"},
		{[]byte{5, 0, 0, 0, 0, 0, 0, 0, 1, 9, 0, 0, 0}, "exiting:5:9"},
		{[]byte{5, 0, 0, 0, 0, 0, 0, 0, 1}, ""},
		{nil, ""},
	} {
		got, err := describeBond(tc.value)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("describeBond(%x) = %q, %v; want %q", tc.value, got, err, tc.want)
		}
	}
}
