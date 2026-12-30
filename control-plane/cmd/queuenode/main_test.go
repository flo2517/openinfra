package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/queueregistry"
)

// Off by default: without --enable nothing is read and nothing is bound.
func TestDisabledByDefault(t *testing.T) {
	err := run([]string{"--chain-rpc", "http://127.0.0.1:1"}, &bytes.Buffer{}, make(chan struct{}))
	if err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("want the disabled refusal, got %v", err)
	}
}

// Enabled with required flags missing: refused before anything starts.
func TestEnabledNeedsEveryFlag(t *testing.T) {
	err := run([]string{"--enable", "--chain-rpc", "http://127.0.0.1:1"}, &bytes.Buffer{}, make(chan struct{}))
	if err == nil || !strings.Contains(err.Error(), "missing required flags") {
		t.Fatalf("want the missing-flags refusal, got %v", err)
	}
}

// An unreadable chain refuses to start, so nothing is admitted or served on a
// guess about the chain.
func TestUnreadableChainRefusesToStart(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	dir := t.TempDir()
	args := []string{
		"--enable", "--chain-rpc", srv.URL,
		"--store-dir", filepath.Join(dir, "store"), "--replay-dir", filepath.Join(dir, "replay"),
		"--genesis-hex", strings.Repeat("00", 32), "--provider-hex", strings.Repeat("11", 32),
		"--bundle", filepath.Join(dir, "missing.json"),
	}
	err := run(args, &bytes.Buffer{}, make(chan struct{}))
	if err == nil || !strings.Contains(err.Error(), "refusing to start") {
		t.Fatalf("want a refusal to start, got %v", err)
	}
}

// fakeChain answers the finalized head, its header at height, and lease
// storage. A key missing from leases answers null; failing makes every call fail.
type fakeChain struct {
	leases  map[string][]byte
	height  string
	failing bool
}

func (f *fakeChain) Call(method string, params ...any) (json.RawMessage, error) {
	if f.failing {
		return nil, errors.New("node down")
	}
	switch method {
	case "chain_getFinalizedHead":
		return json.RawMessage(`"0xfinal"`), nil
	case "chain_getHeader":
		return json.RawMessage(fmt.Sprintf(`{"number":%q}`, f.height)), nil
	case "state_getStorage":
		if params[1] != "0xfinal" {
			return nil, fmt.Errorf("storage at %v, want the finalized block", params[1])
		}
		v, ok := f.leases[params[0].(string)]
		if !ok {
			return json.RawMessage("null"), nil
		}
		return json.Marshal("0x" + hex.EncodeToString(v))
	}
	return nil, fmt.Errorf("unexpected %s", method)
}

var (
	testProvider = [32]byte{0x11}
	testConsumer = byte(0xcd)
)

// leaseRecord is provider(32) consumer(32) resource(32) start(4) end(4) state(1).
func leaseRecord(provider [32]byte, consumer byte, end uint32, state byte) []byte {
	rec := make([]byte, 105)
	copy(rec[0:32], provider[:])
	rec[32] = consumer
	binary.LittleEndian.PutUint32(rec[100:104], end)
	rec[104] = state
	return rec
}

func leasesWith(rec []byte) *fakeChain {
	return &fakeChain{height: "0x10", leases: map[string][]byte{blockchainbridge.LeaseStorageKey(7): rec}}
}

func checkerOver(f *fakeChain) chainLeases {
	return chainLeases{reader: queueregistry.NewChainReader(f, ""), provider: testProvider}
}

// A live lease for this provider, not yet at its end block, gives its consumer.
func TestLiveLeaseGivesItsConsumer(t *testing.T) {
	c, ok := checkerOver(leasesWith(leaseRecord(testProvider, testConsumer, 0x20, leaseStateActive))).Consumer(7)
	if !ok || c[0] != testConsumer {
		t.Fatalf("live lease = %x %v", c[:1], ok)
	}
}

// A lease the chain does not hold is refused.
func TestMissingLeaseIsRefused(t *testing.T) {
	if _, ok := checkerOver(&fakeChain{height: "0x10"}).Consumer(7); ok {
		t.Fatal("a lease the chain does not hold must be refused")
	}
}

// A lease that names another provider is refused.
func TestLeaseOfAnotherProviderIsRefused(t *testing.T) {
	other := [32]byte{0x22}
	if _, ok := checkerOver(leasesWith(leaseRecord(other, testConsumer, 0x20, leaseStateActive))).Consumer(7); ok {
		t.Fatal("a lease that names another provider must be refused")
	}
}

// A lease whose state is not Active is refused.
func TestNotLiveLeaseIsRefused(t *testing.T) {
	for _, state := range []byte{0, 2, 3} {
		if _, ok := checkerOver(leasesWith(leaseRecord(testProvider, testConsumer, 0x20, state))).Consumer(7); ok {
			t.Fatalf("a lease in state %d must be refused", state)
		}
	}
}

// A lease whose end block the finalized height has reached is refused.
func TestEndedLeaseIsRefused(t *testing.T) {
	// finalized height 0x10 = 16; end 16 is reached, end 17 is not.
	if _, ok := checkerOver(leasesWith(leaseRecord(testProvider, testConsumer, 0x10, leaseStateActive))).Consumer(7); ok {
		t.Fatal("a lease whose end block is reached must be refused")
	}
	if _, ok := checkerOver(leasesWith(leaseRecord(testProvider, testConsumer, 0x11, leaseStateActive))).Consumer(7); !ok {
		t.Fatal("a lease one block past the finalized height must still be usable")
	}
}

// A failed read or a wrong-length record is refused.
func TestLeaseReadFailureIsRefused(t *testing.T) {
	if _, ok := checkerOver(&fakeChain{failing: true}).Consumer(7); ok {
		t.Fatal("an unreadable chain must refuse the lease")
	}
	short := leasesWith(make([]byte, 60))
	if _, ok := checkerOver(short).Consumer(7); ok {
		t.Fatal("a lease record of the wrong length must be refused")
	}
}

// The node signs only with both the key and the certificate: one without the other refuses.
func TestNodeKeyAndCertificateGoTogether(t *testing.T) {
	args := []string{"--enable", "--chain-rpc", "http://127.0.0.1:1", "--store-dir", t.TempDir(), "--replay-dir", t.TempDir(),
		"--genesis-hex", strings.Repeat("00", 32), "--provider-hex", strings.Repeat("00", 32), "--node-key-file", "/nonexistent"}
	err := run(args, &bytes.Buffer{}, make(chan struct{}))
	if err == nil || !strings.Contains(err.Error(), "go together") {
		t.Fatalf("want the both-or-neither refusal, got %v", err)
	}
}

// QG102, QG121: with both folders given, the node takes each lock once. A second lock on a folder the
// same process holds is refused, so a start that took one twice would fail here with "in use", not with
// the chain error it is meant to reach.
func TestStateAndStoreLocksAreTakenOnce(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	dir := t.TempDir()
	args := []string{
		"--enable", "--chain-rpc", srv.URL,
		"--store-dir", filepath.Join(dir, "store"), "--state-dir", filepath.Join(dir, "state"),
		"--replay-dir", filepath.Join(dir, "replay"),
		"--genesis-hex", strings.Repeat("00", 32), "--provider-hex", strings.Repeat("11", 32),
		"--bundle", filepath.Join(dir, "missing.json"),
	}
	err := run(args, &bytes.Buffer{}, make(chan struct{}))
	if err == nil {
		t.Fatal("the start reached no refusal")
	}
	if strings.Contains(err.Error(), "in use") {
		t.Fatalf("a folder lock was refused by this same process: %v", err)
	}
}
