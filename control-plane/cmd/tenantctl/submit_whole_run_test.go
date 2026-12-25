package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/pkg/tenantclient"
)

// stubChain answers the genesis and stops every other call, so a run stops before any payment is sent.
func stubChain(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var q struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.Unmarshal(raw, &q)
		if q.Method == "chain_getBlockHash" {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":"0x%s"}`, q.ID, strings.Repeat("11", 32))
			return
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"error":{"code":1,"message":"stub chain stops at %s"}}`, q.ID, q.Method)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// submitArgv is a submit with the given wallet and extra flags, as a customer types it.
func submitArgv(chain, wallet string, extra ...string) []string {
	args := []string{"submit", "--wallet", wallet, "--chain", chain, "--mailboxes", "http://127.0.0.1:1",
		"--image", "r.example/a@sha256:" + strings.Repeat("a", 64),
		"--workload-id", "11111111-1111-4111-8111-111111111111",
		"--cpu-millicores", "250", "--ram-mb", "64", "--storage-gb", "1", "--duration-blocks", "100"}
	return append(args, extra...)
}

func newWallet(t *testing.T, dir string) string {
	t.Helper()
	wallet := filepath.Join(dir, "w.key")
	if err := os.WriteFile(wallet, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	return wallet
}

// records lists the submit records beside a wallet.
func records(t *testing.T, wallet string) []string {
	t.Helper()
	matches, err := filepath.Glob(wallet + ".submit-*.json")
	if err != nil {
		t.Fatal(err)
	}
	return matches
}

// runs the submit: a stub chain stops it before any payment, so only the refusal and the record matter here.
func TestAPlainSubmitCanBeRerun(t *testing.T) {
	chain := stubChain(t).URL
	wallet := newWallet(t, t.TempDir())
	for i := 1; i <= 2; i++ {
		err := run(submitArgv(chain, wallet))
		if errors.Is(err, errSubmitSpecChanged) {
			t.Fatalf("run %d of a plain submit was refused: %v", i, err)
		}
	}
	if got := records(t, wallet); len(got) != 0 {
		t.Fatalf("a plain submit wrote records %v: only a submit with --image-key keeps one", got)
	}
}

func TestASubmitWithTheKeyKeepsOneRecordAndCanBeRerun(t *testing.T) {
	chain := stubChain(t).URL
	dir := t.TempDir()
	wallet := newWallet(t, dir)
	keyPath := filepath.Join(dir, "img.key")
	if _, err := tenantclient.CreateImageSigningKey(keyPath); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 2; i++ {
		err := run(submitArgv(chain, wallet, "--image-key", keyPath))
		if errors.Is(err, errSubmitSpecChanged) {
			t.Fatalf("run %d with the key was refused: %v", i, err)
		}
	}
	if got := records(t, wallet); len(got) != 1 {
		t.Fatalf("the reruns with the key keep %d records, want one: %v", len(got), got)
	}
}

func TestASubmitWithoutTheKeyAfterOneWithItIsRefused(t *testing.T) {
	chain := stubChain(t).URL
	dir := t.TempDir()
	wallet := newWallet(t, dir)
	keyPath := filepath.Join(dir, "img.key")
	if _, err := tenantclient.CreateImageSigningKey(keyPath); err != nil {
		t.Fatal(err)
	}
	_ = run(submitArgv(chain, wallet, "--image-key", keyPath))
	if err := run(submitArgv(chain, wallet)); !errors.Is(err, errSubmitSpecChanged) {
		t.Fatalf("a rerun without the key: got %v, want errSubmitSpecChanged", err)
	}
}

func TestAChangedFlagAfterASubmitWithTheKeyIsRefused(t *testing.T) {
	chain := stubChain(t).URL
	dir := t.TempDir()
	wallet := newWallet(t, dir)
	keyPath := filepath.Join(dir, "img.key")
	if _, err := tenantclient.CreateImageSigningKey(keyPath); err != nil {
		t.Fatal(err)
	}
	_ = run(submitArgv(chain, wallet, "--image-key", keyPath))
	err := run(submitArgv(chain, wallet, "--image-key", keyPath, "--cpu-millicores", "500"))
	if !errors.Is(err, errSubmitSpecChanged) {
		t.Fatalf("a changed flag: got %v, want errSubmitSpecChanged", err)
	}
}

// From another folder, with the same wallet, the same record is found.
func TestAnotherFolderFindsTheSameRecord(t *testing.T) {
	chain := stubChain(t).URL
	dir := t.TempDir()
	wallet := newWallet(t, dir)
	keyPath := filepath.Join(dir, "img.key")
	if _, err := tenantclient.CreateImageSigningKey(keyPath); err != nil {
		t.Fatal(err)
	}
	_ = run(submitArgv(chain, wallet, "--image-key", keyPath))
	t.Chdir(t.TempDir())
	err := run(submitArgv(chain, wallet, "--image-key", keyPath))
	if errors.Is(err, errSubmitSpecChanged) {
		t.Fatalf("from another folder the rerun was refused: %v", err)
	}
	if got := records(t, wallet); len(got) != 1 {
		t.Fatalf("from another folder: %d records, want one: %v", len(got), got)
	}
}

// A symlink to the same wallet finds the same record: the record sits beside the file, not the path.
func TestASymlinkToTheWalletFindsTheSameRecord(t *testing.T) {
	chain := stubChain(t).URL
	dir := t.TempDir()
	wallet := newWallet(t, dir)
	link := filepath.Join(t.TempDir(), "linked.key")
	if err := os.Symlink(wallet, link); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "img.key")
	if _, err := tenantclient.CreateImageSigningKey(keyPath); err != nil {
		t.Fatal(err)
	}
	_ = run(submitArgv(chain, wallet, "--image-key", keyPath))
	err := run(submitArgv(chain, link, "--image-key", keyPath))
	if errors.Is(err, errSubmitSpecChanged) {
		t.Fatalf("through a symlink the rerun was refused: %v", err)
	}
	if got := records(t, wallet); len(got) != 1 {
		t.Fatalf("through a symlink: %d records beside the wallet, want one: %v", len(got), got)
	}
}

// A plain rerun after a submit with --logs is checked against the record too: a changed flag is refused
// before paying, and the same flags go on.
func TestAPlainRerunAfterALogsSubmitIsCheckedAgainstTheRecord(t *testing.T) {
	chain := stubChain(t).URL
	dir := t.TempDir()
	wallet := newWallet(t, dir)
	logKey := filepath.Join(dir, "storage.key")
	if err := os.WriteFile(logKey, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	writeGrantSeedFor(t, logKey)
	// A mailbox with the log-grant route answers the preflight's POST with 405. Both runs name it, since the mailbox is in the spec.
	withRoute := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	t.Cleanup(withRoute.Close)
	logs := []string{"--logs", "--salt-hex", strings.Repeat("07", 32), "--mailboxes", withRoute.URL, "--log-key", logKey, "--log-day-bytes", "1000", "--log-total-bytes", "10000",
		"--allow-http-mailboxes", "--log-copy", filepath.Join(dir, "copy.json")}
	t.Setenv(logsSwitchVar, "true")
	_ = run(submitArgv(chain, wallet, logs...))
	if len(records(t, wallet)) != 1 {
		t.Fatal("the --logs submit did not keep its record")
	}
	if err := run(submitArgv(chain, wallet, "--salt-hex", strings.Repeat("07", 32), "--mailboxes", withRoute.URL, "--cpu-millicores", "500")); !errors.Is(err, errSubmitSpecChanged) {
		t.Fatalf("a plain rerun with a changed flag: got %v, want errSubmitSpecChanged", err)
	}
}
