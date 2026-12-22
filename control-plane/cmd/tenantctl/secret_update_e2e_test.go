package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/hybridkem"
)

// suNode is a fake node for the whole secret-update command: the genesis, a finalized
// head at block 1000, one lease record and one published encryption key.
type suNode struct {
	mu    sync.Mutex
	lease string
	enc   string
	// Every finalized-head call issues a new hash, and a storage read is answered only
	// at a hash this node issued. readAt records the hash each storage read asked for.
	heads  int
	issued map[string]bool
	readAt []string
}

func (n *suNode) serve(t *testing.T, genesis [32]byte, provider [32]byte) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		var result any
		switch request.Method {
		case "chain_getBlockHash":
			result = "0x" + hex.EncodeToString(genesis[:])
		case "chain_getFinalizedHead":
			n.heads++
			hash := fmt.Sprintf("0x%064x", n.heads)
			if n.issued == nil {
				n.issued = map[string]bool{}
			}
			n.issued[hash] = true
			result = hash
		case "chain_getHeader":
			result = map[string]string{"number": "0x3e8"} // block 1000 at every head
		case "state_getStorage":
			key, _ := request.Params[0].(string)
			at, _ := request.Params[1].(string)
			n.readAt = append(n.readAt, at)
			if !n.issued[at] {
				t.Errorf("storage read %s asked for a block hash this node never issued: %q", key, at)
			}
			switch key {
			case blockchainbridge.LeaseStorageKey(7):
				result = n.lease
			case blockchainbridge.EncryptionKeysStorageKey(provider):
				result = n.enc
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": result})
	}))
}

func TestSecretUpdateRunsTheWholeCommandAgainstAFakeNodeAndMailbox(t *testing.T) {
	genesis := [32]byte{0xaa}
	provider := [32]byte{9}
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	walletSeed := bytes.Repeat([]byte{0x11}, 32)
	consumer := ed25519.NewKeyFromSeed(walletSeed).Public().(ed25519.PublicKey)
	if err := os.WriteFile(path("wallet"), walletSeed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path("tsi"), bytes.Repeat([]byte{0x22}, 64), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path("value"), []byte("value-two"), 0o600); err != nil {
		t.Fatal(err)
	}
	encPub, _, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	leaseRecord := func(consumer []byte, state byte) string {
		record := make([]byte, 105)
		copy(record, provider[:])
		copy(record[32:], consumer)
		binary.LittleEndian.PutUint32(record[100:], 5000)
		record[104] = state
		return "0x" + hex.EncodeToString(record)
	}
	node := &suNode{enc: "0x" + hex.EncodeToString(encPub.Bytes())}
	node.lease = leaseRecord(consumer, leaseStateActive)
	chain := node.serve(t, genesis, provider)
	t.Cleanup(chain.Close)

	var puts []string
	var mu sync.Mutex
	mailbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		puts = append(puts, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(mailbox.Close)

	// Every chain read of one run must be pinned to one finalized head (SV5): the
	// storage reads of a run all ask for the same block hash.
	pinned := func(t *testing.T) {
		t.Helper()
		node.mu.Lock()
		defer node.mu.Unlock()
		if len(node.readAt) == 0 {
			t.Fatal("the run read no storage at all")
		}
		for _, at := range node.readAt {
			if at != node.readAt[0] {
				t.Fatalf("storage reads used different heads in one run: %v", node.readAt)
			}
		}
		node.readAt = nil
	}
	run := func(provider string, notAfter string) error {
		args := []string{
			"--wallet", path("wallet"), "--tsi-seed", path("tsi"),
			"--chain", chain.URL, "--mailbox", mailbox.URL,
			"--lease-id", "7", "--secret-name", "db", "--value-file", path("value"),
			"--version", "2", "--not-after", notAfter,
		}
		if provider != "" {
			args = append(args, "--provider", provider)
		}
		err := runSecretUpdate(args)
		pinned(t)
		return err
	}
	sent := func() int { mu.Lock(); defer mu.Unlock(); return len(puts) }
	providerHex := hex.EncodeToString(provider[:])

	// A refused command sends nothing. Each refusal is checked by its own cause.
	if err := run("", "1000"); err == nil || !strings.Contains(err.Error(), "behind the finalized head") {
		t.Fatalf("a deadline at the finalized head must be refused: %v", err)
	}
	if err := run("", "15401"); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("a deadline far past the head must be refused: %v", err)
	}
	if err := run(hex.EncodeToString(make([]byte, 32)), "1500"); err == nil || !strings.Contains(err.Error(), "not this lease's provider") {
		t.Fatalf("a --provider that is not the lease's must be refused: %v", err)
	}
	node.lease = leaseRecord(bytes.Repeat([]byte{0x33}, 32), leaseStateActive)
	if err := run("", "1500"); err == nil || !strings.Contains(err.Error(), "not this lease's consumer") {
		t.Fatalf("a wallet that is not the consumer must be refused: %v", err)
	}
	node.lease = leaseRecord(consumer, 0)
	if err := run("", "1500"); err == nil || !strings.Contains(err.Error(), "not active") {
		t.Fatalf("an inactive lease must be refused: %v", err)
	}
	// SV4: an Active lease whose end is at or before the finalized head is refused.
	ended := leaseRecord(consumer, leaseStateActive)
	endedRecord, _ := hex.DecodeString(strings.TrimPrefix(ended, "0x"))
	binary.LittleEndian.PutUint32(endedRecord[100:], 1000)
	node.lease = "0x" + hex.EncodeToString(endedRecord)
	if err := run("", "1500"); err == nil || !strings.Contains(err.Error(), "ended at block") {
		t.Fatalf("an Active lease past its end must be refused: %v", err)
	}
	if sent() != 0 {
		t.Fatalf("a refused command sent %d request(s)", sent())
	}

	// The lease is Active and the wallet is its consumer: the command runs end to end
	// and sends one PUT to the lease's secret path. --provider is optional.
	node.lease = leaseRecord(consumer, leaseStateActive)
	if err := run("", "1500"); err != nil {
		t.Fatalf("the whole command must run: %v", err)
	}
	if err := run(providerHex, "1500"); err != nil {
		t.Fatalf("the command with a matching --provider must run: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(puts) != 2 || !strings.HasPrefix(puts[0], "PUT /secret-updates/7/") {
		t.Fatalf("the mailbox got %v, want two PUTs to /secret-updates/7/", puts)
	}
}

func TestSecretUpdateRefusesOversizeAndShortSeedFilesBeforeTheChain(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, bytes.Repeat([]byte{1}, MaxSecretValueBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readValueFile(big); err == nil || !strings.Contains(err.Error(), "over") {
		t.Fatalf("a value over the limit must be refused: %v", err)
	}
	short := filepath.Join(dir, "short")
	if err := os.WriteFile(short, bytes.Repeat([]byte{2}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	// A 32-byte file is the ML-DSA half only: the command must refuse it, not run.
	err := runSecretUpdate([]string{"--wallet", short, "--tsi-seed", short, "--chain", "http://127.0.0.1:1", "--mailbox", "http://127.0.0.1:1", "--lease-id", "7", "--secret-name", "db", "--value-file", short, "--version", "2", "--not-after", "1500"})
	if err == nil {
		t.Fatal("a 32-byte TSI seed file must be refused")
	}
}
