package blockchainbridge

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func repeated(value byte) (out [32]byte) {
	copy(out[:], bytes.Repeat([]byte{value}, 32))
	return out
}

func authorityVectors(t *testing.T) map[string][]byte {
	t.Helper()
	file, err := os.ReadFile("../../../docs/adr/vectors/authority-calls.txt")
	if err != nil {
		t.Fatal(err)
	}
	vectors := map[string][]byte{}
	for line := range strings.Lines(string(file)) {
		if name, value, ok := strings.Cut(strings.TrimSpace(line), " "); ok && name != "#" {
			if vectors[name], err = hex.DecodeString(value); err != nil {
				t.Fatal(err)
			}
		}
	}
	return vectors
}

func vectorKeys() AuthorityKeys {
	keys := AuthorityKeys{Aura: repeated(2), Grandpa: repeated(3)}
	copy(keys.AuraProof[:], bytes.Repeat([]byte{4}, 64))
	copy(keys.GrandpaProof[:], bytes.Repeat([]byte{5}, 64))
	return keys
}

// The runtime's own half is the_calls_are_the_ones_the_commands_encode.
func TestAuthorityCallsMatchTheRuntime(t *testing.T) {
	vectors := authorityVectors(t)
	state := AuthorityState{
		AuraKeys:    [][32]byte{repeated(2), repeated(7)},
		GrandpaKeys: [][32]byte{repeated(3), repeated(8)},
	}
	adopt, err := AdoptAuthoritiesCall(state, [][32]byte{repeated(1), repeated(6)}, 9)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := ParseDoubleVote(vectors["report_double_vote"][2:])
	if err != nil {
		t.Fatal(err)
	}
	if proof.SetID() != 6 || proof.Round() != 7 || proof.Voter() != repeated(8) {
		t.Fatalf("proof read as list %d, round %d, voter %x", proof.SetID(), proof.Round(), proof.Voter())
	}
	for name, got := range map[string][]byte{
		"adopt":              adopt,
		"admit":              AdmitAuthorityCall(repeated(1), vectorKeys()),
		"remove":             RemoveAuthorityCall(repeated(1)),
		"set_operator":       SetAuthorityOperatorCall(repeated(1), repeated(6)),
		"replace_keys":       append([]byte{authoritiesPalletIndex, replaceAuthorityKeysCallIndex}, vectorKeys().Bytes()...),
		"report_double_vote": append([]byte{authoritiesPalletIndex, reportDoubleVoteCallIndex}, proof...),
	} {
		if !bytes.Equal(got, vectors[name]) {
			t.Errorf("%s = %x\nwant %x", name, got, vectors[name])
		}
	}
	// The execution of a proposal carries a bound that covers its call.
	for name, vector := range map[string]string{
		"adopt": "execute_bound_adopt", "admit": "execute_bound", "remove": "execute_bound", "set_operator": "execute_bound",
	} {
		execute := encodeGovernanceExecuteCall(3, executeWeightBound(vectors[name]))
		if !bytes.Equal(execute[6:], vectors[vector]) {
			t.Errorf("%s is executed with the bound %x, want %x", name, execute[6:], vectors[vector])
		}
	}
}

func TestAdoptNamesEveryPresentAuthorityOnce(t *testing.T) {
	state := AuthorityState{AuraKeys: [][32]byte{repeated(2), repeated(7)}, GrandpaKeys: [][32]byte{repeated(3), repeated(8)}}
	for name, operators := range map[string][][32]byte{
		"one operator short": {repeated(1)},
		"one twice":          {repeated(1), repeated(1)},
	} {
		if _, err := AdoptAuthoritiesCall(state, operators, 0); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKeysMadeForAnotherOperatorOrChainAreRefused(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	// The message is the runtime's own, with this key in the place of the vector's.
	message := authorityVectors(t)["possession_message"]
	copy(message[len(message)-32:], public)
	keys := AuthorityKeys{Aura: repeated(2), Grandpa: [32]byte(public)}
	copy(keys.GrandpaProof[:], ed25519.Sign(private, message))
	if err := CheckAuthorityKeys(keys, repeated(9), repeated(1)); err != nil {
		t.Fatalf("keys the runtime takes: %v", err)
	}
	if CheckAuthorityKeys(keys, repeated(9), repeated(6)) == nil {
		t.Error("accepted for another operator")
	}
	if CheckAuthorityKeys(keys, repeated(8), repeated(1)) == nil {
		t.Error("accepted for another chain")
	}
	parsed, err := ParseAuthorityKeys(keys.Bytes())
	if err != nil || parsed != keys {
		t.Fatalf("keys read back as %+v, %v", parsed, err)
	}
}

// authorityChain answers for a chain of two authorities whose voters the node
// numbers nodeSetID.
func authorityChain(t *testing.T, places []byte, nodeSetID string) *RPCClient {
	t.Helper()
	lists := func(keys [][32]byte, weight []byte) string {
		value := compactUint(uint64(len(keys)))
		for _, key := range keys {
			value = append(append(value, key[:]...), weight...)
		}
		return `"0x` + hex.EncodeToString(value) + `"`
	}
	key := func(pallet, item string) string {
		return "0x" + hex.EncodeToString(append(twox128([]byte(pallet)), twox128([]byte(item))...))
	}
	storage := map[string]string{
		key("Aura", "Authorities"):    lists([][32]byte{repeated(2), repeated(7)}, nil),
		key("Grandpa", "Authorities"): lists([][32]byte{repeated(3), repeated(8)}, []byte{1, 0, 0, 0, 0, 0, 0, 0}),
	}
	if places != nil {
		storage[key("Authorities", "Places")] = `"0x` + hex.EncodeToString(places) + `"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params []string        `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		result := "null"
		switch req.Method {
		case "chain_getFinalizedHead":
			result = `"0x` + strings.Repeat("11", 32) + `"`
		case "grandpa_roundState":
			result = `{"setId":` + nodeSetID + `,"best":{"round":1}}`
		case "state_getStorage":
			if value, ok := storage[req.Params[0]]; ok {
				result = value
			}
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, result)
	}))
	t.Cleanup(server.Close)
	client, err := NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestTheNodeDecidesTheNumberOfTheList(t *testing.T) {
	ctx := t.Context()
	proposal, ok := ParseAuthorityProposal(authorityVectors(t)["adopt"])
	if !ok || proposal.SetID != 9 || len(proposal.Adopt) != 2 {
		t.Fatalf("adopt read as %+v, %t", proposal, ok)
	}
	if err := CheckAuthorityProposal(ctx, authorityChain(t, nil, "9"), proposal); err != nil {
		t.Fatalf("the node counts the same: %v", err)
	}
	if err := CheckAuthorityProposal(ctx, authorityChain(t, nil, "8"), proposal); err == nil {
		t.Fatal("accepted a number the node does not count")
	}
	proposal.Adopt[1].Grandpa = repeated(5)
	if err := CheckAuthorityProposal(ctx, authorityChain(t, nil, "9"), proposal); err == nil {
		t.Fatal("accepted a key the chain does not have")
	}
	remove, _ := ParseAuthorityProposal(authorityVectors(t)["remove"])
	if err := CheckAuthorityProposal(ctx, authorityChain(t, nil, "0"), remove); err == nil {
		t.Fatal("accepted a removal before the authorities were adopted")
	}
}

func TestAnAuthorityProposalIsReadBackFromTheChain(t *testing.T) {
	vectors := authorityVectors(t)
	state, err := ReadFinalizedAuthorities(t.Context(), authorityChain(t, vectors["places"], "0"))
	if err != nil {
		t.Fatal(err)
	}
	want := AuthorityPlace{Operator: repeated(1), Aura: repeated(2), Grandpa: repeated(3), KeysSince: 10}
	if len(state.Places) != 1 || state.Places[0] != want || len(state.AuraKeys) != 2 || state.GrandpaKeys[1] != repeated(8) {
		t.Fatalf("state = %+v", state)
	}
	// One place, held by operator 1 with the vector's keys.
	for name, took := range map[string]bool{"admit": true, "adopt": false, "remove": false, "set_operator": false} {
		proposal, ok := ParseAuthorityProposal(vectors[name])
		if !ok {
			t.Fatalf("%s is not read", name)
		}
		if proposal.TookEffect(state) != took {
			t.Errorf("%s took effect = %t, want %t", name, !took, took)
		}
		if text, err := DescribeGovernanceCall(vectors[name]); err != nil || !strings.Contains(text, hex.EncodeToString(bytes.Repeat([]byte{1}, 32))) {
			t.Errorf("%s is described as %q, %v", name, text, err)
		}
	}
	state.Places[0].Operator = repeated(6)
	for _, name := range []string{"remove", "set_operator"} {
		if proposal, _ := ParseAuthorityProposal(vectors[name]); !proposal.TookEffect(state) {
			t.Errorf("%s did not take effect", name)
		}
	}
	// The operator's own calls are no proposals.
	for _, name := range []string{"replace_keys", "report_double_vote"} {
		if _, ok := ParseAuthorityProposal(vectors[name]); ok {
			t.Errorf("%s is read as a proposal", name)
		}
	}
}
