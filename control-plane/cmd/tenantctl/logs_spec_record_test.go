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

	"github.com/openinfra/network/internal/compositesig"
)

// A rerun of submit --logs with a changed flag is a different spec: refused before paying. The same flags go on.
func TestALogsRerunWithAChangedFlagIsRefusedBeforePaying(t *testing.T) {
	t.Setenv(logsSwitchVar, "true")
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
	if _, err := compositesig.LoadOrCreateSeedFile(grantSeedPath(logKey)); err != nil {
		t.Fatal(err)
	}
	base := func(cpu string) []string {
		return []string{"submit", "--wallet", wallet, "--chain", srv.URL, "--mailboxes", "http://127.0.0.1:50195",
			"--allow-http-mailboxes", "--image", "r.example/a@sha256:" + strings.Repeat("a", 64),
			"--workload-id", "11111111-1111-4111-8111-111111111111", "--salt-hex", strings.Repeat("07", 32),
			"--cpu-millicores", cpu, "--ram-mb", "64", "--storage-gb", "1", "--duration-blocks", "100",
			"--logs", "--log-key", logKey, "--log-observation-key", observationKeyFile(t), "--log-day-bytes", "1000", "--log-total-bytes", "10000"}
	}
	_ = run(base("250"))
	// The logs fingerprint catches a changed flag first; either refusal is before paying.
	if err := run(base("500")); err == nil || !strings.Contains(err.Error(), "refused before paying") {
		t.Fatalf("a changed flag on a --logs rerun: got %v, want a refusal before paying", err)
	}
	if err := run(base("250")); errors.Is(err, errSubmitSpecChanged) {
		t.Fatalf("the same flags on a --logs rerun were refused: %v", err)
	}
}
