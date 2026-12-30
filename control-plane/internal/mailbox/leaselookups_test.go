package mailbox

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// countingNode serves one lease value for every lease, the account's key and a head the test moves.
type countingNode struct {
	mu     sync.Mutex
	head   byte
	key    []byte
	heads  int
	reads  int
	broken bool
}

func (n *countingNode) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var request struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params []string        `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&request)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.broken {
		http.Error(w, "down", http.StatusBadGateway)
		return
	}
	result := "null"
	switch request.Method {
	case "chain_getFinalizedHead":
		n.heads++
		result = fmt.Sprintf(`"0x%s"`, strings.Repeat(fmt.Sprintf("%02x", n.head), 32))
	case "state_getStorage":
		n.reads++
		account := testConsumerAccount()
		keyEntry := blockchainbridge.MapStorageKey("Keys", "CurrentKey", account[:])
		if request.Params[0] != keyEntry {
			lease := make([]byte, LeaseEncodedLen)
			copy(lease[leaseConsumerStart:], account[:])
			lease[LeaseEncodedLen-1] = LeaseStateActive
			result = `"0x` + hex.EncodeToString(lease) + `"`
		} else if n.key != nil {
			result = `"0x` + hex.EncodeToString(n.key) + `"`
		}
	}
	_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, request.ID, result)
}

func (n *countingNode) set(change func()) {
	n.mu.Lock()
	defer n.mu.Unlock()
	change()
}

func validatorOver(t *testing.T, node *countingNode) *RPCValidator {
	t.Helper()
	srv := httptest.NewServer(node)
	t.Cleanup(srv.Close)
	rpc, err := blockchainbridge.NewRPCClient(srv.URL, &http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return NewRPCValidator(rpc)
}

// A lease and its key are read once per finalized head, however many PUTs name it, and a key changed at a
// new head is seen by the next PUT.
func TestALeaseIsReadOncePerFinalizedHead(t *testing.T) {
	node := &countingNode{head: 1}
	validator := validatorOver(t, node)
	var all sync.WaitGroup
	if _, _, _, err := validator.LeaseSigner(context.Background(), 5); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		all.Add(1)
		go func() {
			defer all.Done()
			if _, exists, key, err := validator.LeaseSigner(context.Background(), 5); err != nil || !exists || key != testConsumerAccount() {
				t.Errorf("LeaseSigner = %v %x %v", exists, key, err)
			}
		}()
	}
	all.Wait()
	node.set(func() {
		if node.reads != 2 {
			t.Errorf("storage reads = %d, want 2: the lease and its key", node.reads)
		}
		if node.heads > 10 {
			t.Errorf("head reads = %d for 101 PUTs, want a few", node.heads)
		}
		node.head, node.key = 2, make([]byte, 32)
	})
	if _, _, key, err := validator.LeaseSigner(context.Background(), 5); err != nil || key != ([32]byte{}) {
		t.Fatalf("after the key change: %x %v, want the new key at once", key, err)
	}
}

// The leases read in a second are bounded for all sources together. A lease already read stays available,
// and time gives lookups back.
func TestLeaseLookupsAreBounded(t *testing.T) {
	node := &countingNode{head: 1}
	validator := validatorOver(t, node)
	if err := validator.SetLeaseLookupLimit(1); err != nil {
		t.Fatal(err)
	}
	for lease := uint64(1); lease <= lookupBurst; lease++ {
		if _, _, _, err := validator.LeaseSigner(context.Background(), lease); err != nil {
			t.Fatal(err)
		}
		// Only the bound is tested here, not the clock.
		validator.lookups.open.refilled = time.Now().Add(time.Hour)
	}
	before := node.reads
	if _, _, _, err := validator.LeaseSigner(context.Background(), 99); !errors.Is(err, ErrTooManyLookups) || !errors.Is(err, ErrChainUnavailable) {
		t.Fatalf("err = %v, want ErrTooManyLookups", err)
	}
	if node.reads != before {
		t.Fatal("a refused lookup read the node")
	}
	if _, _, _, err := validator.LeaseSigner(context.Background(), 1); err != nil {
		t.Fatalf("a lease read at this head: %v", err)
	}
	validator.lookups.open.refilled = time.Now().Add(-2 * time.Second)
	if _, _, _, err := validator.LeaseSigner(context.Background(), 99); err != nil {
		t.Fatalf("after two seconds: %v", err)
	}
}

// A read that failed is not kept, and a caller that gives up doesn't end the read others wait for.
func TestAFailedLookupIsNotKept(t *testing.T) {
	node := &countingNode{head: 1, broken: true}
	validator := validatorOver(t, node)
	if _, _, _, err := validator.LeaseSigner(context.Background(), 5); !errors.Is(err, ErrChainUnavailable) {
		t.Fatalf("err = %v, want ErrChainUnavailable", err)
	}
	node.set(func() { node.broken = false })
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, err := validator.LeaseSigner(gone, 5); err == nil {
		t.Fatal("a cancelled caller got an answer")
	}
	if _, exists, _, err := validator.LeaseSigner(context.Background(), 5); err != nil || !exists {
		t.Fatalf("LeaseSigner = %v %v", exists, err)
	}
}

// A source has a number of PUTs a minute that end without a valid signature, on every route. Past it the
// chain isn't read for it any more. PUTs with a valid signature don't count, and other sources keep theirs.
func TestPutsWithoutAValidSignatureAreLimitedPerSource(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	if err := server.ConfigureUnprovenPutLimit(3); err != nil {
		t.Fatal(err)
	}
	h := server.Handler()
	body := validEnvelope()
	send := func(from, signature string) int {
		req := httptest.NewRequest(http.MethodPut, "/envelopes/5", strings.NewReader(string(body)))
		req.RemoteAddr = from
		req.Header.Set(SignatureHeader, signature)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	raw := consumerSignature(testKey(), testGenesis, 5, body)
	good := hex.EncodeToString(raw)
	raw[len(raw)-1] ^= 1
	bad := hex.EncodeToString(raw)
	for i := 0; i < 10; i++ {
		if code := send("192.0.2.1:1", good); code == http.StatusTooManyRequests || code == http.StatusForbidden {
			t.Fatalf("PUT %d with a valid signature: status = %d", i, code)
		}
	}
	for i := 0; i < 3; i++ {
		if code := send("192.0.2.1:1", bad); code != http.StatusForbidden {
			t.Fatalf("false signature %d: status = %d, want 403", i, code)
		}
	}
	reads := validator.stateReads
	if code := send("192.0.2.1:2", bad); code != http.StatusTooManyRequests {
		t.Fatalf("past the limit: status = %d, want 429", code)
	}
	secret := secretTestSID()
	req := httptest.NewRequest(http.MethodPut, "/secret-updates/5/"+hex.EncodeToString(secret[:]), nil)
	req.RemoteAddr = "192.0.2.1:3"
	if _, _, ok := server.provePut(httptest.NewRecorder(), req, 5); ok {
		t.Fatal("the limit is not shared by the routes")
	}
	if validator.stateReads != reads {
		t.Fatal("a refused PUT read the chain")
	}
	if code := send("192.0.2.2:1", bad); code != http.StatusForbidden {
		t.Fatalf("another source: status = %d, want 403", code)
	}
}

// Every route that reads a lease's key for a PUT counts it.
func TestEveryLeaseRouteCountsAPutWithoutAValidSignature(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	server.enableSnapshotOrdersInMemory(4)
	if err := server.ConfigureIngress(4, 4); err != nil {
		t.Fatal(err)
	}
	if err := server.ConfigureUnprovenPutLimit(1); err != nil {
		t.Fatal(err)
	}
	h := server.Handler()
	secret := secretTestSID()
	for i, route := range []struct {
		path   string
		header map[string]string
	}{
		{"/envelopes/5", nil},
		{"/envelopes/5" + LayersPathSuffix, nil},
		{"/envelopes/5" + LogGrantPathSuffix, nil},
		{"/envelopes/5/ingress/0", nil},
		{"/snapshot-orders/5/1", map[string]string{SnapshotOrderSignatureHdr: strings.Repeat("00", 64)}},
		{"/secret-updates/5/" + hex.EncodeToString(secret[:]), map[string]string{
			SecretVersionHeader: "1", SecretNotAfterHeader: "1000",
			ConsumerSignatureHdr:  strings.Repeat("00", 65),
			SecretTSISignatureHdr: hex.EncodeToString(tsiStub()),
		}},
	} {
		codes := []int{}
		for range 2 {
			req := httptest.NewRequest(http.MethodPut, route.path, strings.NewReader(string(validEnvelope())))
			req.RemoteAddr = fmt.Sprintf("192.0.2.%d:1", i+1)
			req.Header.Set(SignatureHeader, strings.Repeat("00", 65))
			for name, value := range route.header {
				req.Header.Set(name, value)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			codes = append(codes, rec.Code)
		}
		if codes[0] != http.StatusForbidden || codes[1] != http.StatusTooManyRequests {
			t.Errorf("%s: statuses = %v, want 403 then 429", route.path, codes)
		}
	}
}

// The sources of one IPv6 network can't use up the lookups everyone shares.
func TestOneIPv6NetworkHasFewUnprovenPuts(t *testing.T) {
	server, _, _, _ := testServer(t)
	allowed := 0
	for site := 0; site < 100; site++ {
		for lan := 0; lan < 100; lan++ {
			req := httptest.NewRequest(http.MethodPut, "/envelopes/5", nil)
			req.RemoteAddr = fmt.Sprintf("[2001:db8:%x:%x::1]:1", site, lan)
			if _, _, ok := server.provePut(httptest.NewRecorder(), req, 5); ok {
				allowed++
			}
		}
	}
	if most := DefaultLeaseLookupsPerSecond * 60 / 2; allowed > most {
		t.Fatalf("one /32 got %d PUTs in a minute, want at most half of the shared %d", allowed, 2*most)
	}
}

// A part of the lookups is kept for the sources that sent a PUT with a valid signature.
func TestKnownSourcesKeepAPartOfTheLookups(t *testing.T) {
	validator := validatorOver(t, &countingNode{head: 1})
	server := NewServer(NewStore(4), validator, &recordingLogger{})
	from := func(source string) (context.Context, func()) {
		req := httptest.NewRequest(http.MethodPut, "/envelopes/5", nil)
		req.RemoteAddr = source + ":1"
		ctx, proven, ok := server.provePut(httptest.NewRecorder(), req, 5)
		if !ok {
			t.Fatal("refused by the source's own limit")
		}
		return ctx, proven
	}
	_, proven := from("192.0.2.1")
	proven()
	// Everything open to all sources is used up.
	validator.lookups.open = lookupBucket{perSecond: 1, refilled: time.Now().Add(time.Hour)}
	stranger, _ := from("192.0.2.2")
	if _, _, _, err := validator.LeaseSigner(stranger, 1); !errors.Is(err, ErrTooManyLookups) {
		t.Fatalf("an unknown source: %v, want ErrTooManyLookups", err)
	}
	known, _ := from("192.0.2.1")
	if _, _, _, err := validator.LeaseSigner(known, 1); err != nil {
		t.Fatalf("a known source: %v", err)
	}
	if total := validator.lookups.reserved.perSecond; total != 20 {
		t.Fatalf("reserved = %d a second, want 20 of the default 50", total)
	}
}

// One lease makes few sources known at a time, whoever sends its signed PUT again; and a source is
// forgotten a day after its last one.
func TestALeaseMakesFewSourcesKnown(t *testing.T) {
	var known knownSources
	start := time.Now()
	for i := range 100 {
		known.add(fmt.Sprintf("192.0.2.%d", i), 7, start.Add(time.Duration(i)*time.Second))
	}
	known.add("198.51.100.1", 8, start)
	count := 0
	for i := range 100 {
		if known.has(fmt.Sprintf("192.0.2.%d", i), start.Add(2*time.Minute)) {
			count++
		}
	}
	if count != sourcesPerLease || !known.has("192.0.2.99", start) || !known.has("198.51.100.1", start) {
		t.Fatalf("lease 7 made %d sources known, want its last %d, and lease 8's own", count, sourcesPerLease)
	}
	// A PUT under another lease keeps a source known, and it still counts for the first.
	known.add("192.0.2.96", 8, start.Add(time.Hour))
	known.add("192.0.2.200", 7, start.Add(2*time.Hour))
	if !known.has("192.0.2.96", start.Add(2*time.Hour)) || known.has("192.0.2.97", start.Add(2*time.Hour)) {
		t.Fatal("the source longest without a PUT did not make room")
	}
	if known.has("192.0.2.96", start.Add(time.Hour+knownFor)) {
		t.Fatal("a source is known for more than a day")
	}
	for i := range maxKnownSources + 10 {
		known.add(fmt.Sprintf("source-%d", i), uint64(100+i), start)
	}
	if len(known.sources) != maxKnownSources {
		t.Fatalf("%d sources held, want %d", len(known.sources), maxKnownSources)
	}
	known.add("later", 1, start.Add(3*knownFor))
	if len(known.sources) != 1 || len(known.perLease) != 1 {
		t.Fatalf("%d sources and %d leases held after three days, want 1 and 1", len(known.sources), len(known.perLease))
	}
}

// The confirmation is read only for a PUT with a valid signature.
func TestAFalseSignatureDoesNotReadTheConfirmation(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, true)
	body := validEnvelope()
	signature := consumerSignature(testKey(), testGenesis, 5, body)
	if rec := putWithSignature(server, 5, body, signature); rec.Code != http.StatusConflict {
		t.Fatalf("a confirmed lease: status = %d, want 409", rec.Code)
	}
	signature[len(signature)-1] ^= 1
	if rec := putWithSignature(server, 5, body, signature); rec.Code != http.StatusForbidden {
		t.Fatalf("a false signature: status = %d, want 403", rec.Code)
	}
}
