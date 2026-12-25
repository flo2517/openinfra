package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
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
		"--logs", "--log-key", logKey, "--log-day-bytes", "1000", "--log-total-bytes", "10000"}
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
