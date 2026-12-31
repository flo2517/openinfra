package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
)

// keyInForceChain serves the reads a log grant makes for one lease: the lease record names account as its consumer,
// and the account's key in force is current (empty storage means the account acts for itself).
func keyInForceChain(t *testing.T, account [32]byte, current []byte) *httptest.Server {
	t.Helper()
	const finalized = 100
	record := make([]byte, 105)
	provider := bytes.Repeat([]byte{1}, 32)
	copy(record[:32], provider)
	copy(record[32:64], account[:])
	binary.LittleEndian.PutUint32(record[100:104], 5000)
	record[104] = 1 // active
	leaseKey := blockchainbridge.LeaseStorageKey(1)
	keyKey := blockchainbridge.MapStorageKey("Keys", "CurrentKey", account[:])
	// The provider's registry record: owner, public key, then status 0 (active).
	providerRecord := append(append(make([]byte, 32), bytes.Repeat([]byte{2}, 32)...), 0)
	providerKey := blockchainbridge.MapStorageKey("ProviderRegistry", "Providers", provider)
	hash := "0x" + strings.Repeat("11", 32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var q struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		if err := json.Unmarshal(raw, &q); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		result := any(nil)
		switch q.Method {
		case "chain_getBlockHash", "chain_getFinalizedHead":
			result = hash
		case "chain_getHeader":
			result = map[string]any{"number": fmt.Sprintf("0x%x", finalized)}
		case "state_getStorage":
			key, _ := q.Params[0].(string)
			switch key {
			case leaseKey:
				result = "0x" + hex.EncodeToString(record)
			case providerKey:
				result = "0x" + hex.EncodeToString(providerRecord)
			case keyKey:
				if current != nil {
					result = "0x" + hex.EncodeToString(current)
				}
			}
		default:
			http.Error(w, "stub chain stops at "+q.Method, http.StatusBadRequest)
			return
		}
		resp, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": result})
		_, _ = w.Write(resp)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// keyInForceFixture writes the wallet (its seed file is also the log key), its grant key and the observation key.
func keyInForceFixture(t *testing.T) (dir, wallet, observation string, account [32]byte) {
	t.Helper()
	dir = t.TempDir()
	seed := bytes.Repeat([]byte{7}, 32)
	wallet = filepath.Join(dir, "tenant.key")
	if err := os.WriteFile(wallet, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(grantSeedPath(wallet), bytes.Repeat([]byte{0x32}, compositesig.MLDSASeedSize), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, _, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	observation = filepath.Join(dir, "observation.pub")
	if err := os.WriteFile(observation, []byte(hex.EncodeToString(pub.Bytes())), 0o600); err != nil {
		t.Fatal(err)
	}
	account = [32]byte(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	return dir, wallet, observation, account
}

func keyInForceArgs(chain, wallet, observation, copyPath string) []string {
	return []string{"--wallet", wallet, "--key", wallet, "--observation-key", observation, "--chain", chain,
		"--mailboxes", "http://127.0.0.1:1", "--allow-http-mailboxes", "--lease", "1",
		"--log-day-bytes", "1024", "--log-total-bytes", "4096", "--copy", copyPath}
}

// A lease whose account rotated its key refuses the old wallet before any grant is made.
func TestALogGrantRefusesAWalletThatIsNotTheKeyInForce(t *testing.T) {
	dir, wallet, observation, account := keyInForceFixture(t)
	rotated := bytes.Repeat([]byte{0x55}, 32)
	srv := keyInForceChain(t, account, rotated)
	var out, errOut bytes.Buffer
	err := runLogsGrant(keyInForceArgs(srv.URL, wallet, observation, filepath.Join(dir, "copy.json")), &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "is not its key in force: no grant made") {
		t.Fatalf("want a refusal before any grant, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "copy.json")); statErr == nil {
		t.Fatal("a refused grant left a copy behind")
	}
}

// With no rotation the wallet is the key in force, so the check passes and the command goes on past it.
func TestALogGrantAcceptsTheWalletThatIsTheKeyInForce(t *testing.T) {
	dir, wallet, observation, account := keyInForceFixture(t)
	srv := keyInForceChain(t, account, nil)
	var out, errOut bytes.Buffer
	err := runLogsGrant(keyInForceArgs(srv.URL, wallet, observation, filepath.Join(dir, "copy.json")), &out, &errOut)
	if err != nil && strings.Contains(err.Error(), "is not its key in force") {
		t.Fatalf("the wallet is the key in force, but the command refused it: %v", err)
	}
}
