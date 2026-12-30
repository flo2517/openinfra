package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

func TestTheLogMailboxesAreCheckedBeforePaying(t *testing.T) {
	cases := []struct {
		name      string
		mailboxes string
		allowHTTP bool
		wantErr   bool
	}{
		{"empty list", "", false, true},
		{"plain http without the development switch", "http://127.0.0.1:50195", false, true},
		{"plain http with the development switch", "http://127.0.0.1:50195", true, false},
		{"https", "https://mailbox.example.net", false, false},
		{"another scheme", "ftp://mailbox.example.net", true, true},
		{"one good and one bad", "https://mailbox.example.net,http://x", false, true},
	}
	for _, c := range cases {
		err := logsMailboxCheck(c.mailboxes, c.allowHTTP)
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err=%v, want error=%v", c.name, err, c.wantErr)
		}
	}
}

// A bad mailbox in submit --logs is refused before anything is paid: no call that pays is sent to the chain.
func TestABadMailboxIsRefusedBeforePaying(t *testing.T) {
	t.Setenv(logsSwitchVar, "true")
	var mu sync.Mutex
	var methods []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var q struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.Unmarshal(raw, &q)
		mu.Lock()
		methods = append(methods, q.Method)
		mu.Unlock()
		if q.Method == "chain_getBlockHash" {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":"0x%s"}`, q.ID, strings.Repeat("11", 32))
			return
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"error":{"code":1,"message":"stub chain stops"}}`, q.ID)
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	wallet := filepath.Join(dir, "w.key")
	if err := os.WriteFile(wallet, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	logKey := filepath.Join(dir, "storage.key")
	if err := os.WriteFile(logKey, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"submit", "--wallet", wallet, "--chain", srv.URL, "--mailboxes", "http://127.0.0.1:1",
		"--image", "r.example/a@sha256:" + strings.Repeat("a", 64),
		"--workload-id", "11111111-1111-4111-8111-111111111111", "--salt-hex", strings.Repeat("07", 32),
		"--cpu-millicores", "250", "--ram-mb", "64", "--storage-gb", "1", "--duration-blocks", "100",
		"--logs", "--log-key", logKey, "--log-observation-key", observationKeyFile(t), "--log-day-bytes", "1000", "--log-total-bytes", "10000"}
	err := run(args)
	if err == nil || !strings.Contains(err.Error(), "refused before paying") {
		t.Fatalf("a bad mailbox: got %v, want a refusal before paying", err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, method := range methods {
		if strings.HasPrefix(method, "author_") {
			t.Fatalf("a call that pays (%s) was sent before the refusal", method)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "logs-record-11111111-1111-4111-8111-111111111111.json")); err == nil {
		t.Fatal("a refused submit wrote its logs record")
	}
}

// Each check of the log grant that needs no chain answer refuses before anything is paid: no call that pays is
// sent, and the refusal says so.
func TestTheLogGrantChecksRefuseBeforePaying(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv(logsSwitchVar, "true")
	cases := []struct {
		name  string
		setup func(t *testing.T, dir string) (chain, mailboxes string, extra []string)
	}{
		{"https without a certificate", func(t *testing.T, dir string) (string, string, []string) {
			return "", "https://mailbox.example.net", nil
		}},
		{"a chain away from this machine without --trust-rpc", func(t *testing.T, dir string) (string, string, []string) {
			return "http://203.0.113.7:9944", "http://127.0.0.1:50195", []string{"--allow-http-mailboxes"}
		}},
		{"a log key with no grant key", func(t *testing.T, dir string) (string, string, []string) {
			return "", "http://127.0.0.1:50195", []string{"--allow-http-mailboxes", "--log-key-missing"}
		}},
		{"a valid grant copy from an earlier lease", func(t *testing.T, dir string) (string, string, []string) {
			earlier := filepath.Join(dir, "earlier.json")
			if err := os.WriteFile(earlier, []byte(`{"lease":1}`), 0o600); err != nil {
				t.Fatal(err)
			}
			writeGrantSeedFor(t, filepath.Join(dir, "storage.key"))
			return "", "http://127.0.0.1:50195", []string{"--allow-http-mailboxes", "--log-copy", earlier}
		}},
		{"a mailbox without the log-grant route", func(t *testing.T, dir string) (string, string, []string) {
			writeGrantSeedFor(t, filepath.Join(dir, "storage.key"))
			off := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.NotFound(w, r)
			}))
			t.Cleanup(off.Close)
			return "", off.URL, []string{"--allow-http-mailboxes"}
		}},
		{"a damaged grant copy", func(t *testing.T, dir string) (string, string, []string) {
			writeGrantSeedFor(t, filepath.Join(dir, "storage.key"))
			damaged := filepath.Join(dir, "damaged.json")
			if err := os.WriteFile(damaged, []byte("{not json"), 0o600); err != nil {
				t.Fatal(err)
			}
			return "", "http://127.0.0.1:50195", []string{"--allow-http-mailboxes", "--log-copy", damaged}
		}},
		{"a copy in a folder that does not exist", func(t *testing.T, dir string) (string, string, []string) {
			writeGrantSeedFor(t, filepath.Join(dir, "storage.key"))
			return "", "http://127.0.0.1:50195", []string{"--allow-http-mailboxes", "--log-copy", filepath.Join(dir, "missing", "copy.json")}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var mu sync.Mutex
			var methods []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				var q struct {
					ID     any    `json:"id"`
					Method string `json:"method"`
				}
				_ = json.Unmarshal(raw, &q)
				mu.Lock()
				methods = append(methods, q.Method)
				mu.Unlock()
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"error":{"code":1,"message":"stub chain stops"}}`, q.ID)
			}))
			defer srv.Close()
			dir := t.TempDir()
			t.Chdir(dir)
			wallet := filepath.Join(dir, "w.key")
			if err := os.WriteFile(wallet, make([]byte, 32), 0o600); err != nil {
				t.Fatal(err)
			}
			logKey := filepath.Join(dir, "storage.key")
			if err := os.WriteFile(logKey, make([]byte, 32), 0o600); err != nil {
				t.Fatal(err)
			}
			chain, mailboxes, extra := c.setup(t, dir)
			if chain == "" {
				chain = srv.URL
			}
			var clean []string
			for _, arg := range extra {
				if arg != "--log-key-missing" {
					clean = append(clean, arg)
				}
			}
			args := []string{"submit", "--wallet", wallet, "--chain", chain, "--mailboxes", mailboxes,
				"--image", "r.example/a@sha256:" + strings.Repeat("a", 64),
				"--workload-id", "11111111-1111-4111-8111-111111111111", "--salt-hex", strings.Repeat("07", 32),
				"--cpu-millicores", "250", "--ram-mb", "64", "--storage-gb", "1", "--duration-blocks", "100",
				"--logs", "--log-key", logKey, "--log-observation-key", observationKeyFile(t), "--log-day-bytes", "1000", "--log-total-bytes", "10000"}
			args = append(args, clean...)
			err := run(args)
			if err == nil || !strings.Contains(err.Error(), "refused before paying") {
				t.Fatalf("got %v, want a refusal before paying", err)
			}
			mu.Lock()
			defer mu.Unlock()
			for _, method := range methods {
				if strings.HasPrefix(method, "author_") {
					t.Fatalf("a call that pays (%s) was sent before the refusal", method)
				}
			}
		})
	}
}

// writeGrantSeedFor writes the ML-DSA half of the grant key next to logKey, as object grant-key does,
// so that a case reaches the check it is about and not the missing-seed refusal.
func writeGrantSeedFor(t *testing.T, logKey string) {
	t.Helper()
	if _, err := compositesig.LoadOrCreateSeedFile(grantSeedPath(logKey)); err != nil {
		t.Fatal(err)
	}
}

// TestTheLogGrantPreflightPassesWhenAllIsReady is the case where every check passes: the refusals above
// are only meaningful if a complete setup gets through.
func TestTheLogGrantPreflightPassesWhenAllIsReady(t *testing.T) {
	dir := t.TempDir()
	logKey := filepath.Join(dir, "storage.key")
	if err := os.WriteFile(logKey, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	writeGrantSeedFor(t, logKey)
	copyPath := filepath.Join(dir, "copy.json")
	// A mailbox with the route answers the probe's POST with 405, as the route does for any method but GET and PUT.
	on := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", "GET, PUT")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	t.Cleanup(on.Close)
	if _, err := logsGrantPreflight("http://127.0.0.1:9944", false, on.URL, "", true, logKey, copyPath, io.Discard); err != nil {
		t.Fatalf("a complete setup was refused: %v", err)
	}
}

// The Agent takes a log grant only from the lease's consumer: another log key is refused before paying.
func TestALogKeyThatIsNotTheWalletIsRefusedBeforePaying(t *testing.T) {
	t.Setenv(logsSwitchVar, "true")
	box := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Allow", "GET, PUT")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer box.Close()
	var paid atomic.Bool
	chain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(string(raw), "author_") {
			paid.Store(true)
		}
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"stub chain stops"}}`)
	}))
	defer chain.Close()
	dir := t.TempDir()
	t.Chdir(dir)
	wallet, logKey := filepath.Join(dir, "w.key"), filepath.Join(dir, "storage.key")
	for path, seed := range map[string][]byte{wallet: make([]byte, 32), logKey: bytes.Repeat([]byte{1}, 32)} {
		if err := os.WriteFile(path, seed, 0o600); err != nil {
			t.Fatal(err)
		}
		writeGrantSeedFor(t, path)
	}
	submit := func(key string) error {
		return run([]string{"submit", "--wallet", wallet, "--chain", chain.URL, "--mailboxes", box.URL, "--allow-http-mailboxes",
			"--image", "r.example/a@sha256:" + strings.Repeat("a", 64),
			"--workload-id", "11111111-1111-4111-8111-111111111111", "--salt-hex", strings.Repeat("07", 32),
			"--cpu-millicores", "250", "--ram-mb", "64", "--storage-gb", "1", "--duration-blocks", "100",
			"--logs", "--log-key", key, "--log-observation-key", observationKeyFile(t), "--log-day-bytes", "1000", "--log-total-bytes", "10000"})
	}
	if err := submit(logKey); err == nil || !strings.Contains(err.Error(), "not the wallet's key") {
		t.Fatalf("another log key: %v", err)
	}
	if err := submit(wallet); err == nil || strings.Contains(err.Error(), "not the wallet's key") {
		t.Fatalf("the wallet as the log key: %v", err)
	}
	if paid.Load() {
		t.Fatal("a call that pays was sent")
	}
}
