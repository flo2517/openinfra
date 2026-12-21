package main

import (
	"bytes"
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

// fakeChain answers the finalized head, its header and lease storage. A lease
// key missing from leases answers null; failing makes every call fail.
type fakeChain struct {
	leases  map[string][]byte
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
		return json.RawMessage(`{"number":"0x10"}`), nil
	case "state_getStorage":
		if params[1] != "0xfinal" {
			return nil, fmt.Errorf("storage at %v, want the finalized block", params[1])
		}
		v, ok := f.leases[params[0].(string)]
		if !ok {
			return json.RawMessage("null"), nil
		}
		return json.Marshal("0x" + fmt.Sprintf("%x", v))
	}
	return nil, fmt.Errorf("unexpected %s", method)
}

// leaseRecord is provider(32) consumer(32) resource(32) start(4) end(4) state(1).
func leaseRecord(consumer byte) []byte {
	rec := make([]byte, 105)
	rec[32] = consumer
	rec[104] = 1
	return rec
}

// The consumer comes from the finalized lease record, read at the finalized block.
func TestLeaseConsumerComesFromTheChain(t *testing.T) {
	fc := &fakeChain{leases: map[string][]byte{blockchainbridge.LeaseStorageKey(7): leaseRecord(0xcd)}}
	l := chainLeases{reader: queueregistry.NewChainReader(fc, "")}
	if c, ok := l.Consumer(7); !ok || c[0] != 0xcd {
		t.Fatalf("lease 7 = %x %v", c[:1], ok)
	}
	if _, ok := l.Consumer(8); ok {
		t.Fatal("a lease the chain does not hold must not be accepted")
	}
}

// A failed or malformed read refuses: the node never trusts a lease it could not read.
func TestLeaseReadFailureRefuses(t *testing.T) {
	down := chainLeases{reader: queueregistry.NewChainReader(&fakeChain{failing: true}, "")}
	if _, ok := down.Consumer(7); ok {
		t.Fatal("an unreadable chain must refuse the lease")
	}
	bad := &fakeChain{leases: map[string][]byte{blockchainbridge.LeaseStorageKey(7): make([]byte, 60)}}
	if _, ok := (chainLeases{reader: queueregistry.NewChainReader(bad, "")}).Consumer(7); ok {
		t.Fatal("a lease record of the wrong length must refuse")
	}
}
