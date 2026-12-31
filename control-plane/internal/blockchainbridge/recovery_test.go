package blockchainbridge

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"
)

// stalledNode is a chain whose finalized head is block `finalized` while its
// best block is `best`. A submitted extrinsic goes to block best+1.
type stalledNode struct {
	mu              sync.Mutex
	finalized, best uint64
	submitCode      int  // JSON-RPC error answered to the submission
	paused          bool // EscrowPaused once the extrinsic is in a block
	extrinsics      []string
	pendingNonces   int // calls to system_accountNextIndex
	included        uint64
	syncing         bool
	finalizes       bool // finality follows the best block after the submission
	// replaceOnce reorganises the block holding the call away once blocks stand
	// on it, and includes the call again one block later.
	replaceOnce bool
	replaced    uint64
	// values answers state_getStorage for one key at one block: two forks
	// hold different values under the same key.
	values map[storedAt]string
	keys   []string // state_getKeysPaged
}

type storedAt struct{ key, block string }

func (n *stalledNode) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var request struct {
		ID     uint64
		Method string
		Params []any
	}
	_ = json.Unmarshal(raw, &request)
	n.mu.Lock()
	defer n.mu.Unlock()

	answer := map[string]any{"jsonrpc": "2.0", "id": request.ID}
	hashAt := func(number uint64) string {
		if n.replaced != 0 && number >= n.replaced {
			return blockHashHex(number + 1_000_000)
		}
		return blockHashHex(number)
	}
	number := func(hash any) uint64 {
		for i := uint64(0); i <= n.best; i++ {
			if hashAt(i) == hash {
				return i
			}
		}
		return 0
	}
	switch request.Method {
	case "state_getRuntimeVersion":
		answer["result"] = map[string]any{"specVersion": supportedSpecVersion, "transactionVersion": supportedTransactionVersion}
	case "system_health":
		answer["result"] = map[string]any{"peers": 0, "isSyncing": n.syncing, "shouldHavePeers": false}
	case "chain_getBlockHash":
		answer["result"] = hashAt(uint64(request.Params[0].(float64)))
	case "chain_getFinalizedHead":
		if n.finalizes && n.included != 0 {
			n.finalized = n.best
		}
		answer["result"] = blockHashHex(n.finalized)
	case "chain_getHeader":
		at := n.best
		if len(request.Params) == 1 {
			at = number(request.Params[0])
		} else if n.included != 0 {
			// The chain grows while the client waits.
			n.best++
			at = n.best
			if n.replaceOnce && n.best >= n.included+recoveryConfirmations {
				n.replaceOnce = false
				n.replaced = n.included
				n.included++
			}
		}
		answer["result"] = map[string]any{"number": "0x" + strconv.FormatUint(at, 16), "parentHash": blockHashHex(at - 1)}
	case "chain_getBlock":
		at := number(request.Params[0])
		extrinsics := []string{}
		if at == n.included {
			extrinsics = n.extrinsics
		}
		answer["result"] = map[string]any{
			"block":          map[string]any{"header": map[string]any{"number": "0x" + strconv.FormatUint(at, 16), "parentHash": blockHashHex(at - 1)}, "extrinsics": extrinsics},
			"justifications": nil,
		}
	case "system_accountNextIndex":
		n.pendingNonces++
		answer["result"] = 3
	case "state_getKeysPaged":
		keys := n.keys
		if keys == nil {
			keys = []string{}
		}
		answer["result"] = keys
	case "state_getStorage":
		key, _ := request.Params[0].(string)
		block, _ := request.Params[1].(string)
		value, held := n.values[storedAt{key, block}]
		switch {
		case held:
			answer["result"] = value
		case request.Params[0] == escrowPausedStorageKey() && n.paused:
			answer["result"] = "0x01"
		default:
			answer["result"] = nil
		}
	case "author_submitExtrinsic":
		if n.submitCode != 0 {
			answer["error"] = map[string]any{"code": n.submitCode, "message": "refused"}
			break
		}
		encoded := request.Params[0].(string)
		n.extrinsics = append(n.extrinsics, encoded)
		n.best++
		n.included = n.best
		body, _ := decodeHex(encoded)
		digest := blake2b.Sum256(body)
		answer["result"] = "0x" + hex.EncodeToString(digest[:])
	}
	_ = json.NewEncoder(w).Encode(answer)
}

func stalledRegistrar(t *testing.T, node *stalledNode) *Registrar {
	t.Helper()
	server := httptest.NewServer(node)
	t.Cleanup(server.Close)
	rpc, err := NewRPCClient(server.URL, &http.Client{})
	if err != nil {
		t.Fatalf("configure RPC: %v", err)
	}
	registrar := newPKCS8TestRegistrar(t, rpc, "sudo")
	registrar.pollInterval = time.Millisecond
	return registrar
}

func pause(t *testing.T, node *stalledNode, finalityStalled bool) (Included, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	return stalledRegistrar(t, node).SetEscrowPaused(ctx, true, finalityStalled)
}

func TestFinalityStalledSignsFromARecentBestBlock(t *testing.T) {
	node := &stalledNode{finalized: 10, best: 200, paused: true}
	anchor, err := unfinalizedAnchor(context.Background(), stalledRegistrar(t, node).rpc)
	if err != nil {
		t.Fatalf("anchor: %v", err)
	}
	if anchor.Number != 200-recoveryAnchorDepth {
		t.Fatalf("anchor = %d, want %d", anchor.Number, 200-recoveryAnchorDepth)
	}
	result, err := pause(t, node, true)
	if err != nil {
		t.Fatalf("pause: %v", err)
	}
	if result.Block != 201 || result.Final {
		t.Fatalf("result = %+v, want block 201, not final", result)
	}
	if node.best < result.Block+recoveryConfirmations {
		t.Fatalf("reported at best block %d, want %d blocks on block %d", node.best, recoveryConfirmations, result.Block)
	}
	if node.pendingNonces != 1 {
		t.Fatalf("pending nonce reads = %d, want 1", node.pendingNonces)
	}
}

func TestFinalityStalledIsRefusedWhileFinalityKeepsUp(t *testing.T) {
	node := &stalledNode{finalized: 200 - recoveryMinLag + 1, best: 200}
	_, err := pause(t, node, true)
	if !errors.Is(err, ErrFinalityNotStalled) {
		t.Fatalf("error = %v, want ErrFinalityNotStalled", err)
	}
	if len(node.extrinsics) != 0 {
		t.Fatal("a call was submitted")
	}
}

func TestWithoutTheFlagAStallIsNamed(t *testing.T) {
	for _, node := range []*stalledNode{
		{finalized: 10, best: 200, submitCode: 1010}, // past the era window
		{finalized: 10, best: 50},                    // accepted, never finalized
	} {
		_, err := pause(t, node, false)
		if !errors.Is(err, ErrFinalityStalled) {
			t.Fatalf("error = %v, want ErrFinalityStalled", err)
		}
	}
}

func TestAFundingIsReportedOnlyFromAFinalizedBlock(t *testing.T) {
	for _, finalizes := range []bool{true, false} {
		node := &stalledNode{finalized: 199, best: 200, finalizes: finalizes}
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		block, err := stalledRegistrar(t, node).FundAccountFinalized(ctx, [32]byte{2}, 2000)
		cancel()
		if finalizes && (err != nil || block != 201) {
			t.Fatalf("block = %d, %v, want block 201", block, err)
		}
		if !finalizes && err == nil {
			t.Fatal("a transfer that no finalized block holds was reported as done")
		}
		if len(node.extrinsics) != 1 {
			t.Fatalf("%d transfers were submitted, want 1", len(node.extrinsics))
		}
	}
}

func TestPauseThatDidNotApplyIsAnError(t *testing.T) {
	if _, err := pause(t, &stalledNode{finalized: 10, best: 200}, true); err == nil {
		t.Fatal("want an error: the block holds the call but nothing was paused")
	}
}

func TestAReplacedBlockIsNotReported(t *testing.T) {
	node := &stalledNode{finalized: 10, best: 200, paused: true, replaceOnce: true}
	result, err := pause(t, node, true)
	if err != nil {
		t.Fatalf("pause: %v", err)
	}
	if result.Block != 202 {
		t.Fatalf("block = %d, want 202: block 201 was replaced", result.Block)
	}
}

func TestFinalityStalledIsRefusedOnASyncingNode(t *testing.T) {
	node := &stalledNode{finalized: 10, best: 200, syncing: true}
	if _, err := pause(t, node, true); !errors.Is(err, ErrNodeSyncing) {
		t.Fatalf("error = %v, want ErrNodeSyncing", err)
	}
	if len(node.extrinsics) != 0 {
		t.Fatal("a call was submitted")
	}
}

func TestThePauseIsNotLiftedWhileFinalityIsStalled(t *testing.T) {
	node := &stalledNode{finalized: 10, best: 200}
	_, err := stalledRegistrar(t, node).SetEscrowPaused(context.Background(), false, true)
	if !errors.Is(err, ErrResumeNeedsFinality) {
		t.Fatalf("error = %v, want ErrResumeNeedsFinality", err)
	}
	if len(node.extrinsics) != 0 {
		t.Fatal("a call was submitted")
	}
}

func TestAProposalMatchesOnlyItsOwnCode(t *testing.T) {
	code := []byte{0, 'a', 's', 'm', 1}
	proposal := GovernanceProposal{Call: encodeAuthorizeUpgradeCall(UpgradeCodeHash(code))}
	if !ProposesUpgrade(proposal, code) {
		t.Fatal("the proposed code does not match")
	}
	if ProposesUpgrade(proposal, []byte{0, 'a', 's', 'm', 2}) {
		t.Fatal("another code matches")
	}
}

func TestOnlyABlockAnswerMayExceedTheResponseBound(t *testing.T) {
	large := strings.Repeat("0", maxRPCResponseBytes+1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct{ ID uint64 }
		_ = json.NewDecoder(r.Body).Decode(&request)
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": map[string]any{
			"block": map[string]any{"header": map[string]any{"number": "0x1"}, "extrinsics": []string{large}},
		}})
	}))
	t.Cleanup(server.Close)
	rpc, err := NewRPCClient(server.URL, &http.Client{})
	if err != nil {
		t.Fatalf("configure RPC: %v", err)
	}
	if _, err := rpc.Block(context.Background(), "0x00"); err != nil {
		t.Fatalf("a block that carries a runtime upgrade: %v", err)
	}
	if _, err := rpc.RuntimeVersion(context.Background()); err == nil {
		t.Fatal("another answer past the bound was accepted")
	}
}

// proposalRecord is Governance.Proposals[id] for a proposal still being voted
// on that authorizes code.
func proposalRecord(code []byte) string {
	call := encodeAuthorizeUpgradeCall(UpgradeCodeHash(code))
	record := append(make([]byte, 32), compactUint(uint64(len(call)))...)
	record = append(record, call...)
	record = append(record, make([]byte, 32+4)...) // call hash, created at
	record = append(record, 0, 0)                  // voting, no votes
	return "0x" + hex.EncodeToString(record)
}

// A proposal number names one proposal per fork. The vote is signed from a
// block below the best one, so what that block holds is what counts.
func TestAProposalIsReadAtTheBlockTheCallIsSignedFrom(t *testing.T) {
	code, other := []byte{0, 'a', 's', 'm', 1}, []byte{0, 'a', 's', 'm', 2}
	key := governanceProposalStorageKey(3)
	const best, anchor = 200, 200 - recoveryAnchorDepth

	for name, atAnchor := range map[string]string{"another proposal": proposalRecord(other), "no proposal": ""} {
		node := &stalledNode{finalized: 10, best: best, values: map[storedAt]string{
			{key, blockHashHex(best)}: proposalRecord(code),
		}}
		want := ErrProposalNotHeld
		if atAnchor != "" {
			node.values[storedAt{key, blockHashHex(anchor)}], want = atAnchor, ErrOtherProposal
		}
		registrar := stalledRegistrar(t, node)
		if _, _, err := registrar.VoteProposal(context.Background(), 3, true, code, true); !errors.Is(err, want) {
			t.Errorf("approval with %s at the anchor: %v", name, err)
		}
		if _, err := registrar.ExecuteUpgradeProposal(context.Background(), 3, code, true); !errors.Is(err, want) {
			t.Errorf("execution with %s at the anchor: %v", name, err)
		}
		if atAnchor == "" {
			if _, _, err := registrar.VoteProposal(context.Background(), 3, false, nil, true); !errors.Is(err, want) {
				t.Errorf("rejection with %s at the anchor: %v", name, err)
			}
		}
		if len(node.extrinsics) != 0 {
			t.Errorf("with %s at the anchor, %d calls were signed and sent", name, len(node.extrinsics))
		}
	}
}

func TestAnExecutionThatAuthorizesOtherCodeIsAnError(t *testing.T) {
	code := []byte{0, 'a', 's', 'm', 1}
	const best, anchor, included = 200, 200 - recoveryAnchorDepth, 201
	authorized := UpgradeCodeHash([]byte{0, 'a', 's', 'm', 2})
	node := &stalledNode{finalized: 10, best: best, values: map[storedAt]string{
		{governanceProposalStorageKey(3), blockHashHex(anchor)}: proposalRecord(code),
		{authorizedUpgradeKey(), blockHashHex(included)}:        "0x" + hex.EncodeToString(append(authorized[:], 1)),
	}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := stalledRegistrar(t, node).ExecuteUpgradeProposal(ctx, 3, code, true)
	if err == nil || !strings.Contains(err.Error(), "not this file's") {
		t.Fatalf("got %v", err)
	}
}

func TestASecondProposalOfTheSameCodeIsRefused(t *testing.T) {
	code := []byte{0, 'a', 's', 'm', 1}
	key := governanceProposalStorageKey(3)
	node := &stalledNode{finalized: 10, best: 200, keys: []string{key}, values: map[storedAt]string{
		{key, blockHashHex(200)}: proposalRecord(code),
	}}
	_, _, err := stalledRegistrar(t, node).ProposeUpgrade(context.Background(), UpgradeCodeHash(code), true, false)
	if !errors.Is(err, ErrAlreadyProposed) || len(node.extrinsics) != 0 {
		t.Fatalf("got %v with %d calls sent", err, len(node.extrinsics))
	}
}
