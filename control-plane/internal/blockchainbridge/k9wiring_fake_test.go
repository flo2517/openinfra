package blockchainbridge

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/tenantcall"
)

// fakeNode answers the few JSON-RPC methods ReadTenantRequested calls, from the
// committed capture (control-plane/internal/tenantcall/testdata/k9). It runs
// offline, so CI checks the wiring even when the live test is skipped.
type fakeNode struct {
	finalized   string
	headers     map[string]map[string]any // hash -> header
	hashes      map[uint64]string         // number -> canonical hash
	storage     map[string]string         // key -> value hex (absent = no value)
	blocks      map[string][]string       // hash -> extrinsics hex
	versions    map[string][2]uint32      // hash -> spec, tx (default 32/21)
	failStorage bool
}

func (f *fakeNode) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     any    `json:"id"`
		Method string `json:"method"`
		Params []any  `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	reply := func(result any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}
	fail := func(msg string) {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32000, "message": msg}})
	}
	str := func(i int) string { s, _ := req.Params[i].(string); return s }
	switch req.Method {
	case "chain_getFinalizedHead":
		reply(f.finalized)
	case "chain_getHeader":
		h, ok := f.headers[str(0)]
		if !ok {
			fail("no header")
			return
		}
		reply(h)
	case "chain_getBlockHash":
		n, _ := req.Params[0].(float64)
		if h, ok := f.hashes[uint64(n)]; ok {
			reply(h)
		} else {
			reply(nil)
		}
	case "system_accountNextIndex":
		reply(uint64(0))
	case "state_getStorage":
		if f.failStorage {
			fail("storage unavailable")
			return
		}
		if v, ok := f.storage[str(0)]; ok {
			reply(v)
		} else {
			reply(nil)
		}
	case "chain_getBlock":
		ext, ok := f.blocks[str(0)]
		if !ok {
			fail("no block")
			return
		}
		reply(map[string]any{"block": map[string]any{"header": f.headers[str(0)], "extrinsics": ext}})
	case "state_getRuntimeVersion":
		v, ok := f.versions[str(0)]
		if !ok {
			v = [2]uint32{32, 21}
		}
		reply(map[string]any{"specVersion": v[0], "transactionVersion": v[1]})
	default:
		fail("unexpected method " + req.Method)
	}
}

// capturedFake builds the node for the captured lease. terminal is the block
// TerminalLeaseBlocks names. The completion block is at 301 and the schedule at 284.
func capturedFake(t *testing.T, terminal uint32) (*fakeNode, string, string) {
	t.Helper()
	readJSON := func(name string) map[string]any {
		b, err := os.ReadFile("../tenantcall/testdata/k9/" + name)
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	leases := readJSON("leases-value.json")
	completion := readJSON("completion-block.json")
	schedule := readJSON("schedule-block.json")
	completionHash := leases["block_hash"].(string)
	scheduleHash := "0x" + strings.Repeat("5c", 32)
	lease := uint64(leases["lease_id"].(float64))

	headerOf := func(b map[string]any) map[string]any { return b["header"].(map[string]any) }
	exts := func(b map[string]any) []string {
		var out []string
		for _, e := range b["extrinsics"].([]any) {
			out = append(out, e.(string))
		}
		return out
	}
	fk := &fakeNode{
		finalized: completionHash,
		headers: map[string]map[string]any{
			completionHash: headerOf(completion),
			scheduleHash:   headerOf(schedule),
		},
		hashes:   map[uint64]string{0: "0x" + strings.Repeat("11", 32), 301: completionHash, 284: scheduleHash},
		storage:  map[string]string{},
		blocks:   map[string][]string{completionHash: exts(completion), scheduleHash: exts(schedule)},
		versions: map[string][2]uint32{},
	}
	fk.storage[leaseStorageKey(lease)] = leases["value"].(string)
	sched := make([]byte, 88)
	binary.LittleEndian.PutUint32(sched[84:], 284)
	fk.storage[ScheduledLeasesStorageKey(lease)] = "0x" + hex.EncodeToString(sched)
	term := make([]byte, 4)
	binary.LittleEndian.PutUint32(term, terminal)
	fk.storage[TerminalLeaseBlocksStorageKey(lease)] = "0x" + hex.EncodeToString(term)
	return fk, completionHash, scheduleHash
}

func fakeClient(t *testing.T, fk *fakeNode) *RPCClient {
	t.Helper()
	srv := httptest.NewServer(fk)
	t.Cleanup(srv.Close)
	c, err := NewRPCClient(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var fakeBridge tenantcall.Account

func TestWiringHoldsOnTheCapturedCompletion(t *testing.T) {
	fk, anchor, _ := capturedFake(t, 301)
	got, err := fakeClient(t, fk).ReadTenantRequested(context.Background(), 4294967296, anchor, fakeBridge)
	if err != nil {
		t.Fatal(err)
	}
	if got.Answer != tenantcall.AnswerHolds || got.Scope != tenantcall.ScopeTenantSigned || got.ScheduledAt != 284 {
		t.Fatalf("want holds, tenant-signed, scheduled 284; got %+v", got)
	}
}

func TestWiringFailsWhenTheTerminalBlockHoldsNoCompletion(t *testing.T) {
	fk, anchor, _ := capturedFake(t, 284)
	got, err := fakeClient(t, fk).ReadTenantRequested(context.Background(), 4294967296, anchor, fakeBridge)
	if err != nil {
		t.Fatal(err)
	}
	if got.Answer != tenantcall.AnswerFailed {
		t.Fatalf("a terminal block with no consumer completion must be failed, got %v", got.Answer)
	}
}

func TestWiringRefusesANonCanonicalAnchor(t *testing.T) {
	fk, anchor, _ := capturedFake(t, 301)
	fork := "0x" + strings.Repeat("11", 32)
	fk.headers[fork] = fk.headers[anchor]
	got, err := fakeClient(t, fk).ReadTenantRequested(context.Background(), 4294967296, fork, fakeBridge)
	if err != nil {
		t.Fatal(err)
	}
	if got.Answer != tenantcall.AnswerNotVerified {
		t.Fatalf("a non-canonical anchor must be not verified, got %v", got.Answer)
	}
}

func TestWiringReturnsAnErrorWhenTheChainCannotBeRead(t *testing.T) {
	fk, anchor, _ := capturedFake(t, 301)
	fk.failStorage = true
	if _, err := fakeClient(t, fk).ReadTenantRequested(context.Background(), 4294967296, anchor, fakeBridge); err == nil {
		t.Fatal("an unreadable chain must return an error, so the caller reports not verified")
	}
}

func TestWiringTakesTheTerminalRuntimeFromItsParent(t *testing.T) {
	fk, anchor, _ := capturedFake(t, 301)
	// The completion block's own runtime is a row the reader does not know; its
	// parent is the row it should use. The parent's row is unknown, so not verified.
	fk.versions[anchor] = [2]uint32{32, 21}
	parent := fk.headers[anchor]["parentHash"].(string)
	fk.versions[parent] = [2]uint32{31, 21}
	got, err := fakeClient(t, fk).ReadTenantRequested(context.Background(), 4294967296, anchor, fakeBridge)
	if err != nil {
		t.Fatal(err)
	}
	if got.Answer != tenantcall.AnswerNotVerified {
		t.Fatalf("an unknown row at the terminal block's parent must be not verified, got %v", got.Answer)
	}
}
