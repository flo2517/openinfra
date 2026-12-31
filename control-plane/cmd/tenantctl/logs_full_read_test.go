package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/providerkey"
	"github.com/openinfra/network/internal/storagerecord"
	"github.com/openinfra/network/internal/tenantsecrets"
)

// readFakeChain serves the storage the reader reads: the genesis, the finalized head, and the items set by a test.
type readFakeChain struct {
	srv     *httptest.Server
	mu      sync.Mutex
	storage map[string][]byte
}

func newReadFakeChain(t *testing.T, genesis [32]byte) *readFakeChain {
	t.Helper()
	f := &readFakeChain{storage: map[string][]byte{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			ID     json.RawMessage   `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		var result any
		switch req.Method {
		case "chain_getBlockHash":
			result = "0x" + hex.EncodeToString(genesis[:])
		case "chain_getFinalizedHead":
			result = "0x" + strings.Repeat("ab", 32)
		case "chain_getHeader":
			result = map[string]string{"number": "0x3e8"}
		case "state_getStorage":
			var key string
			if len(req.Params) > 0 {
				_ = json.Unmarshal(req.Params[0], &key)
			}
			f.mu.Lock()
			value, ok := f.storage[key]
			f.mu.Unlock()
			if ok {
				result = "0x" + hex.EncodeToString(value)
			}
		default:
			http.Error(w, "unexpected method "+req.Method, http.StatusBadRequest)
			return
		}
		resp, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		_, _ = w.Write(resp)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *readFakeChain) set(key string, value []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.storage[key] = value
}

func (f *readFakeChain) unset(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.storage, key)
}

// leaseItem is pallet_lease::Leases[id]: provider, consumer, resource hash, start, end, state (105 bytes).
func leaseItem(provider, consumer [32]byte, end uint32, state byte) []byte {
	value := make([]byte, 105)
	copy(value[:32], provider[:])
	copy(value[32:64], consumer[:])
	binary.LittleEndian.PutUint32(value[96:100], 1)
	binary.LittleEndian.PutUint32(value[100:104], end)
	value[104] = state
	return value
}

// capture runs fn with stdout and stderr redirected, and returns what each printed.
func capture(t *testing.T, fn func() error) (stdout, stderr string, err error) {
	t.Helper()
	outR, outW, perr := os.Pipe()
	if perr != nil {
		t.Fatal(perr)
	}
	errR, errW, perr := os.Pipe()
	if perr != nil {
		t.Fatal(perr)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outW, errW
	err = fn()
	os.Stdout, os.Stderr = oldOut, oldErr
	outW.Close()
	errW.Close()
	outBytes, _ := io.ReadAll(outR)
	errBytes, _ := io.ReadAll(errR)
	return string(outBytes), string(errBytes), err
}

// passphrase feeds the prompts of a keystore (a non-terminal reads one line each).
func passphrase(t *testing.T, lines string) {
	t.Helper()
	stdinReader = bufio.NewReader(strings.NewReader(lines))
	t.Cleanup(func() { stdinReader = bufio.NewReader(os.Stdin) })
}

// The full read on a fake chain with real keys: the record from submit is read twice, after a key rotation, with
// an ended lease, with a lease of another provider, and with the lease absent from the chain. Two nodes never answer.
func TestTheFullReadOnAFakeChainWithRealKeys(t *testing.T) {
	genesis := [32]byte{0x5a, 0x01}
	dir := t.TempDir()
	t.Chdir(dir)
	p := testPlanWithNoPut(t, testPlan(t, nil))
	p.Genesis = genesis
	p.Records = []storagerecord.Record{rec(2), rec(3)}
	p.Records[0].Address = "127.0.0.1:1"
	p.Records[1].Address = "127.0.0.1:2"
	if err := issueLogGrant(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	chain := newReadFakeChain(t, genesis)
	provider := p.Provider
	var consumer [32]byte
	copy(consumer[:], p.Consumer.Public().(ed25519.PublicKey))
	chain.set(blockchainbridge.LeaseStorageKey(p.Lease), leaseItem(provider, consumer, 100_000, 1))

	key1, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	statement1, blob1 := signedStatement(t, key1, genesis, provider, 1)
	setInForce(chain, provider, statement1, 1)
	statementPath := filepath.Join(dir, "statement-1")
	writeFile(t, statementPath, blob1)

	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	keystore := filepath.Join(dir, "observation.key")
	passphrase(t, "suite-passphrase\nsuite-passphrase\n")
	if err := sealAndWrite(seed, keystore, false); err != nil {
		t.Fatal(err)
	}
	root, err := tenantsecrets.GenerateRoot()
	if err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(dir, "root.seed")
	if err := root.Save(rootPath); err != nil {
		t.Fatal(err)
	}
	wallet := newWallet(t, dir)
	pin := filepath.Join(dir, "pin.json")
	args := func(statement string, extra ...string) []string {
		return append([]string{"-lease", "7", "-record", p.RecordPath, "-chain", chain.srv.URL, "-trust-rpc",
			"-index", filepath.Join(dir, "index.json"), "-root", rootPath, "-key", wallet,
			"-statement", statement, "-pin", pin, "-observation-keystore", keystore}, extra...)
	}
	read := func(statement string, extra ...string) (string, string, error) {
		passphrase(t, "suite-passphrase\n")
		return capture(t, func() error { return runLogsLease(args(statement, extra...)) })
	}
	// Both nodes of this record are silent, so no name is listed: the read exits 6 without --strict.
	incompleteExit := func(err error) bool {
		var exit exitCodeError
		return errors.As(err, &exit) && exit.code == exitIncomplete
	}
	checkSilent := func(out string) {
		t.Helper()
		if strings.Contains(out, "no logs") {
			t.Fatalf("the read says no logs while nodes are silent:\n%s", out)
		}
		for _, line := range strings.Split(out, "\n") {
			if strings.TrimSpace(line) == "complete" {
				t.Fatalf("the read says complete while nodes are silent:\n%s", out)
			}
		}
		for _, node := range []string{"127.0.0.1:1", "127.0.0.1:2"} {
			if !strings.Contains(out, "node did not answer: "+node) {
				t.Fatalf("the silent node %s is not named:\n%s", node, out)
			}
		}
	}

	// First read, then a second read with the same statement: nothing new is written the second time.
	out, _, err := read(statementPath)
	if !incompleteExit(err) {
		t.Fatalf("first read: want exit 6, both nodes silent and no name listed: %v\n%s", err, out)
	}
	checkSilent(out)
	before := readFileBytes(t, p.RecordPath)
	out, _, err = read(statementPath)
	if !incompleteExit(err) {
		t.Fatalf("second read: want exit 6, both nodes silent and no name listed: %v\n%s", err, out)
	}
	checkSilent(out)
	if !bytes.Equal(before, readFileBytes(t, p.RecordPath)) {
		t.Fatal("a second read with the same statement changed the record")
	}

	// A key rotation: counter 2 is read with no flag and is appended to the record.
	key2, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	st2, blob2 := signedStatement(t, key2, genesis, provider, 2)
	statementPath2 := filepath.Join(dir, "statement-2")
	writeFile(t, statementPath2, blob2)
	setInForce(chain, provider, st2, 2)
	out, _, err = read(statementPath2)
	if !incompleteExit(err) {
		t.Fatalf("read after a rotation: want exit 6, both nodes silent and no name listed: %v\n%s", err, out)
	}
	checkSilent(out)
	bodies, err := mustLoad(t, p.RecordPath).StatementBodies()
	if err != nil || len(bodies) != 2 || bodies[1].Counter != 2 {
		t.Fatalf("counter 2 is appended: %v %+v", err, bodies)
	}

	// An ended lease of this provider and consumer is read.
	chain.set(blockchainbridge.LeaseStorageKey(p.Lease), leaseItem(provider, consumer, 1, 3))
	if out, _, err = read(statementPath2); !incompleteExit(err) {
		t.Fatalf("an ended lease of the same provider: want exit 6, no name listed: %v\n%s", err, out)
	}

	// An over lease of another provider is refused, before any node is asked.
	var other [32]byte
	other[0] = 0x77
	chain.set(blockchainbridge.LeaseStorageKey(p.Lease), leaseItem(other, consumer, 1, 3))
	if _, _, err = read(statementPath2); err == nil || !strings.Contains(err.Error(), "names provider") {
		t.Fatalf("a lease of another provider was read: %v", err)
	}

	// A lease the chain does not hold is read alone, and the read says so.
	chain.unset(blockchainbridge.LeaseStorageKey(p.Lease))
	out, stderr, err := read(statementPath2)
	if !incompleteExit(err) {
		t.Fatalf("an absent lease is read alone: want exit 6, no name listed: %v\n%s", err, out)
	}
	if !strings.Contains(stderr, "the chain has no lease") {
		t.Fatalf("an absent lease is not said:\n%s", stderr)
	}
	checkSilent(out)

	// Strict: a silent node is an incomplete read, exit 6.
	chain.set(blockchainbridge.LeaseStorageKey(p.Lease), leaseItem(provider, consumer, 100_000, 1))
	_, _, err = read(statementPath2, "-strict")
	var exit exitCodeError
	if !errors.As(err, &exit) || exit.code != exitIncomplete {
		t.Fatalf("strict read with silent nodes: want exit %d, got %v", exitIncomplete, err)
	}
}

// signedStatement is the provider's key statement at a counter, signed by its key, and its encoded bytes.
func signedStatement(t *testing.T, key *compositesig.PrivateKey, genesis, provider [32]byte, counter uint64) (providerkey.StatementV2, []byte) {
	t.Helper()
	st, err := providerkey.SignV2(key, genesis, provider, counter)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := providerkey.EncodeV2(st)
	if err != nil {
		t.Fatal(err)
	}
	return st, blob
}

// setInForce sets the chain's key in force for a provider: its ed25519 key and its counter, as the pallet stores them.
func setInForce(chain *readFakeChain, provider [32]byte, st providerkey.StatementV2, counter uint64) {
	chain.set(blockchainbridge.MapStorageKey("Keys", "CurrentKey", provider[:]), st.Ed25519[:])
	var rotations [4]byte
	binary.LittleEndian.PutUint32(rotations[:], uint32(counter))
	chain.set(blockchainbridge.MapStorageKey("Keys", "Rotations", provider[:]), rotations[:])
}

func writeFile(t *testing.T, path string, blob []byte) {
	t.Helper()
	if err := os.WriteFile(path, blob, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFileBytes(t *testing.T, path string) []byte {
	t.Helper()
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return blob
}
