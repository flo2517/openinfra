package tenantclient

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

func TestParseEndpoints(t *testing.T) {
	endpoints, err := ParseEndpoints(" http://a:9944 , https://b/rpc,http://a:9944,")
	if err != nil {
		t.Fatal(err)
	}
	if len(endpoints) != 2 || endpoints[0] != "http://a:9944" || endpoints[1] != "https://b/rpc" {
		t.Fatalf("want ordered and de-duplicated, got %v", endpoints)
	}
	for _, bad := range []string{"", " , ", "ftp://a", "http://", "http://user:pw@a", "not a url", "http://h1,http://h2,http://h3,http://h4,http://h5,http://h6,http://h7,http://h8,http://h9"} {
		if _, err := ParseEndpoints(bad); err == nil {
			t.Fatalf("expected %q to be refused", bad)
		}
	}
}

// counting returns a server that answers every request with the given status
// and body, and counts hits.
func counting(status int, body string, hits *atomic.Int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
}

func postTo(t *testing.T, transport http.RoundTripper, target string) (*http.Response, error) {
	t.Helper()
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, target, strings.NewReader(`{"x":1}`))
	if err != nil {
		t.Fatal(err)
	}
	return transport.RoundTrip(request)
}

func TestFailoverSkipsADeadEndpointAndSticksToTheOneThatAnswered(t *testing.T) {
	var deadHits, liveHits atomic.Int32
	dead := counting(http.StatusOK, "", &deadHits)
	deadURL := dead.URL
	dead.Close() // refuses connections
	live := counting(http.StatusOK, "ok", &liveHits)
	defer live.Close()

	transport, err := NewFailoverTransport([]string{deadURL, live.URL}, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		response, err := postTo(t, transport, deadURL)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		body, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if string(body) != "ok" {
			t.Fatalf("request %d: body %q", i, body)
		}
	}
	if liveHits.Load() != 3 {
		t.Fatalf("live endpoint served %d requests, want 3", liveHits.Load())
	}
}

func TestFailoverMovesOnFromServerErrorsButNotFromAnAnswer(t *testing.T) {
	var firstHits, secondHits atomic.Int32
	first := counting(http.StatusServiceUnavailable, "down", &firstHits)
	defer first.Close()
	second := counting(http.StatusOK, `{"error":"a node answer"}`, &secondHits)
	defer second.Close()

	transport, err := NewFailoverTransport([]string{first.URL, second.URL}, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	response, err := postTo(t, transport, first.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || firstHits.Load() != 1 || secondHits.Load() != 1 {
		t.Fatalf("status %d, first %d, second %d", response.StatusCode, firstHits.Load(), secondHits.Load())
	}

	// An HTTP 200 is an answer, even when the body carries a JSON-RPC error:
	// the other endpoint is not asked.
	answering := counting(http.StatusOK, `{"jsonrpc":"2.0","error":{"code":1010}}`, &firstHits)
	defer answering.Close()
	var otherHits atomic.Int32
	other := counting(http.StatusOK, "should not be reached", &otherHits)
	defer other.Close()
	transport, err = NewFailoverTransport([]string{answering.URL, other.URL}, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	response, err = postTo(t, transport, answering.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if otherHits.Load() != 0 {
		t.Fatal("a 200 answer was retried on another endpoint")
	}
}

func TestFailoverIsBoundedAndNamesTheFailure(t *testing.T) {
	var aHits, bHits atomic.Int32
	a := counting(http.StatusBadGateway, "", &aHits)
	defer a.Close()
	b := counting(http.StatusTooManyRequests, "", &bHits)
	defer b.Close()
	transport, err := NewFailoverTransport([]string{a.URL, b.URL}, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := postTo(t, transport, a.URL); err == nil || !strings.Contains(err.Error(), "every endpoint failed") {
		t.Fatalf("want an every-endpoint-failed error, got %v", err)
	}
	if aHits.Load() != 1 || bHits.Load() != 1 {
		t.Fatalf("each endpoint must be tried exactly once, got %d and %d", aHits.Load(), bHits.Load())
	}
}

func TestFailoverTimesOutAHangingEndpoint(t *testing.T) {
	release := make(chan struct{})
	hanging := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer hanging.Close()
	defer close(release)
	var liveHits atomic.Int32
	live := counting(http.StatusOK, "ok", &liveHits)
	defer live.Close()

	transport, err := NewFailoverTransport([]string{hanging.URL, live.URL}, nil, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	response, err := postTo(t, transport, hanging.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("hanging endpoint was not cut off by its attempt timeout (%s)", elapsed)
	}
}

func TestFailoverPassesOtherURLsThroughUntouched(t *testing.T) {
	var chainHits, mailboxHits atomic.Int32
	chain := counting(http.StatusOK, "chain", &chainHits)
	defer chain.Close()
	mailbox := counting(http.StatusServiceUnavailable, "mailbox says no", &mailboxHits)
	defer mailbox.Close()
	transport, err := NewFailoverTransport([]string{chain.URL, "http://127.0.0.1:1"}, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	response, err := postTo(t, transport, mailbox.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable || chainHits.Load() != 0 || mailboxHits.Load() != 1 {
		t.Fatalf("a mailbox request must not be failed over to a chain node: status %d, chain %d, mailbox %d",
			response.StatusCode, chainHits.Load(), mailboxHits.Load())
	}
}

// An "already imported" answer means the pool holds this exact extrinsic,
// whatever led to the second submission. Here a failover resubmits to node B
// after node A accepted the extrinsic and lost its answer (ADR-064 §4):
// SignAndSubmit reports the hash instead of an error. The same conversion
// applies to any other resubmission of the same signed bytes.
func TestSignAndSubmitTreatsAlreadyImportedAsSuccess(t *testing.T) {
	chainA := newFakeChain()
	chainB := newFakeChain()
	var seed [32]byte
	for i := range seed {
		seed[i] = byte(i + 1)
	}

	var aSubmits, bSubmits atomic.Int32
	nodeA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "author_submitExtrinsic") {
			aSubmits.Add(1)
			// Accepted, then the connection drops before any answer.
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		chainA.handler()(w, r)
	}))
	defer nodeA.Close()
	nodeB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "author_submitExtrinsic") {
			bSubmits.Add(1)
			var request struct {
				ID any `json:"id"`
			}
			_ = json.Unmarshal(body, &request)
			response, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": request.ID,
				"error": map[string]any{"code": 1013, "message": "Transaction already imported"}})
			_, _ = w.Write(response)
			return
		}
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		chainB.handler()(w, r)
	}))
	defer nodeB.Close()

	client, err := NewFailoverClient([]string{nodeA.URL, nodeB.URL}, seed[:], &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	version := blockchainbridge.RuntimeVersion{SpecVersion: SupportedSpecVersion, TransactionVersion: SupportedTransactionVersion}
	hash, err := client.SignAndSubmit(context.Background(), []byte{19, 0}, 0, version, [32]byte{})
	if err != nil {
		t.Fatalf("an already-imported answer after failover must be success, got %v", err)
	}
	if len(hash) != 66 || !strings.HasPrefix(hash, "0x") {
		t.Fatalf("want a 0x-prefixed 32-byte hash, got %q", hash)
	}
	if aSubmits.Load() != 1 || bSubmits.Load() != 1 {
		t.Fatalf("each node must see the submission once, got %d and %d", aSubmits.Load(), bSubmits.Load())
	}
}

func TestSignAndSubmitStillReportsOtherPoolErrors(t *testing.T) {
	var seed [32]byte
	chain := newFakeChain()
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "author_submitExtrinsic") {
			var request struct {
				ID any `json:"id"`
			}
			_ = json.Unmarshal(body, &request)
			response, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": request.ID,
				"error": map[string]any{"code": 1010, "message": "Invalid Transaction"}})
			_, _ = w.Write(response)
			return
		}
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		chain.handler()(w, r)
	}))
	defer node.Close()
	client, err := NewClient(node.URL, seed[:], &http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	version := blockchainbridge.RuntimeVersion{SpecVersion: SupportedSpecVersion, TransactionVersion: SupportedTransactionVersion}
	if _, err := client.SignAndSubmit(context.Background(), []byte{19, 0}, 0, version, [32]byte{}); err == nil {
		t.Fatal("an invalid-transaction error must not be swallowed")
	}
}
