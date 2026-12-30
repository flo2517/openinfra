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

func TestTheDeliveryAddressesAreCheckedBeforePaying(t *testing.T) {
	for _, bad := range []string{"htp:/mailbox", "mailbox.example.net", "ftp://mailbox.example.net", "http://"} {
		if err := checkDeliveryLocators([]string{bad}); err == nil {
			t.Errorf("%q passed the check", bad)
		}
	}
	if err := checkDeliveryLocators([]string{"https://mailbox.example.net/envelopes", "http://127.0.0.1:50195"}); err != nil {
		t.Fatalf("good addresses refused: %v", err)
	}
}

// A typing error in --mailboxes of an ordinary submit is refused before anything is paid.
func TestAMistypedMailboxIsRefusedBeforePaying(t *testing.T) {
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
	if err := writeZeroSeed(wallet); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"submit", "--wallet", wallet, "--chain", srv.URL, "--mailboxes", "htp:/mailbox.example.net",
		"--image", "r.example/a@sha256:" + strings.Repeat("a", 64),
		"--workload-id", "11111111-1111-4111-8111-111111111111", "--salt-hex", strings.Repeat("07", 32),
		"--cpu-millicores", "250", "--ram-mb", "64", "--storage-gb", "1", "--duration-blocks", "100"})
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
}

func writeZeroSeed(path string) error {
	return os.WriteFile(path, make([]byte, 32), 0o600)
}
