package blockchainbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// GC6: the reads for one decision carry the head the decision was given, and the head
// is asked for once. The fake node records every request.
func TestTheReadsOfOneDecisionCarryTheSameHead(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	var mu sync.Mutex
	type call struct {
		method string
		params []string
	}
	var calls []call
	inner := chain.handler(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.Unmarshal(body, &req)
		var ps []string
		for _, p := range req.Params {
			var s string
			if json.Unmarshal(p, &s) == nil {
				ps = append(ps, s)
			}
		}
		mu.Lock()
		calls = append(calls, call{method: req.Method, params: ps})
		mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(body))
		inner(w, r)
	}))
	t.Cleanup(srv.Close)
	rpc, err := NewRPCClient(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	registrar := newTipBumpTestRegistrar(t, rpc)

	var consumer [32]byte
	consumer[0] = 0xC1
	req := sampleGroupRequest()
	installGroup(t, chain, consumer, req, []uint64{3, 4})
	lease := make([]byte, 105)
	binary.LittleEndian.PutUint32(lease[100:104], 500)
	lease[104] = leaseStateActive
	chain.put(leaseStorageKey(7), lease)

	ctx := context.Background()
	head, err := registrar.ReadHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	calls = nil
	mu.Unlock()

	if _, _, err := registrar.FinalizedLeaseFactsAt(ctx, head, 7); err != nil {
		t.Fatal(err)
	}
	if _, _, err := registrar.ReplicaLeasesAt(ctx, head, consumer, req.GroupCommitment); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) == 0 {
		t.Fatal("no reads were recorded")
	}
	for _, c := range calls {
		if c.method == "chain_getFinalizedHead" {
			t.Fatal("a decision asked for a fresh head after the pinned one")
		}
		if !containsHead(c.params, head) {
			t.Fatalf("%s carried %v, not the pinned head %s", c.method, c.params, head)
		}
	}
}

func containsHead(params []string, head string) bool {
	for _, p := range params {
		if strings.EqualFold(p, head) {
			return true
		}
	}
	return false
}
