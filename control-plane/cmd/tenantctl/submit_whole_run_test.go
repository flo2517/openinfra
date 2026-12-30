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
		if q.Method == "chain_getBlockHash" || q.Method == "chain_getFinalizedHead" {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":"0x%s"}`, q.ID, strings.Repeat("11", 32))
			return
		}
		// No key has been rotated on this chain: an empty storage read, so the key acts for itself.
		if q.Method == "state_getStorage" {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":null}`, q.ID)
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
	t.Chdir(t.TempDir())
	chain := stubChain(t).URL
	wallet := newWallet(t, t.TempDir())
	for i := 1; i <= 2; i++ {
		err := run(submitArgv(chain, wallet))
		if errors.Is(err, errSubmitSpecChanged) {
			t.Fatalf("run %d of a plain submit was refused: %v", i, err)
		}
	}
	if got := records(t, wallet); len(got) != 1 {
		t.Fatalf("a plain submit kept %d records, want one: every submit records its spec before it pays", len(got))
	}
}

// A first plain submit records its spec, so a rerun with a changed option is refused before paying.
func TestAPlainRerunWithAChangedOptionIsRefused(t *testing.T) {
	t.Chdir(t.TempDir())
	chain := stubChain(t).URL
	wallet := newWallet(t, t.TempDir())
	_ = run(submitArgv(chain, wallet))
	if err := run(submitArgv(chain, wallet, "--cpu-millicores", "500")); !errors.Is(err, errSubmitSpecChanged) {
		t.Fatalf("a plain rerun with a changed option: got %v, want errSubmitSpecChanged", err)
	}
}

// A second lease stays possible: another workload id is another salt, so another record and another spec.
func TestAnotherWorkloadIdIsASecondLease(t *testing.T) {
	t.Chdir(t.TempDir())
	chain := stubChain(t).URL
	wallet := newWallet(t, t.TempDir())
	_ = run(submitArgv(chain, wallet))
	other := submitArgv(chain, wallet, "--cpu-millicores", "500")
	for i, a := range other {
		if a == "11111111-1111-4111-8111-111111111111" {
			other[i] = "22222222-2222-4222-8222-222222222222"
		}
	}
	if err := run(other); errors.Is(err, errSubmitSpecChanged) {
		t.Fatalf("a second lease with another workload id was refused: %v", err)
	}
	if got := records(t, wallet); len(got) != 2 {
		t.Fatalf("two workloads kept %d records, want two", len(got))
	}
}

func TestASubmitWithTheKeyKeepsOneRecordAndCanBeRerun(t *testing.T) {
	t.Chdir(t.TempDir())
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
	t.Chdir(t.TempDir())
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
	t.Chdir(t.TempDir())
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
	t.Chdir(t.TempDir())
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
	t.Chdir(t.TempDir())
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
	if got, _ := filepath.Glob(link + ".submit-*.json"); len(got) != 0 {
		t.Fatalf("a record was written beside the symlink, where the rerun cannot find it: %v", got)
	}
}

// A plain rerun after a submit with --logs is checked against the record too: a changed flag is refused
// before paying, and the same flags go on.
func TestAPlainRerunAfterALogsSubmitIsCheckedAgainstTheRecord(t *testing.T) {
	t.Chdir(t.TempDir())
	chain := stubChain(t).URL
	dir := t.TempDir()
	t.Chdir(dir)
	wallet := newWallet(t, dir)
	logKey := filepath.Join(dir, "storage.key")
	if err := os.WriteFile(logKey, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	writeGrantSeedFor(t, logKey)
	// A mailbox that serves the log-grant route: the probe answers 405 to its POST, as the route does.
	route := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", "GET, PUT")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	t.Cleanup(route.Close)
	logs := []string{"--logs", "--salt-hex", strings.Repeat("07", 32), "--log-key", logKey, "--log-observation-key", observationKeyFile(t), "--log-day-bytes", "1000", "--log-total-bytes", "10000",
		"--allow-http-mailboxes", "--log-copy", filepath.Join(dir, "copy.json"), "--mailboxes", route.URL}
	t.Setenv(logsSwitchVar, "true")
	_ = run(submitArgv(chain, wallet, logs...))
	if len(records(t, wallet)) != 1 {
		t.Fatal("the --logs submit did not keep its record")
	}
	if err := run(submitArgv(chain, wallet, "--salt-hex", strings.Repeat("07", 32), "--cpu-millicores", "500")); !errors.Is(err, errSubmitSpecChanged) {
		t.Fatalf("a plain rerun with a changed flag: got %v, want errSubmitSpecChanged", err)
	}
}
