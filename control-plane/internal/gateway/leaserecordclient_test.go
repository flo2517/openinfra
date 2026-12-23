package gateway

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// GC14c: a silent mailbox listed first does not delay a healthy one behind it.
func TestASilentMailboxDoesNotDelayAHealthyOne(t *testing.T) {
	silent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}))
	defer silent.Close()
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("record"))
	}))
	defer healthy.Close()
	_, priv, _ := ed25519.GenerateKey(nil)
	c := LeaseRecordClient{HTTP: &http.Client{Timeout: 20 * time.Second}, Dev: true, Key: priv, Mailboxes: []string{silent.URL, healthy.URL}}
	start := time.Now()
	wire, err := c.Fetch(context.Background(), 7, 1, func([]byte) bool { return true })
	if err != nil || string(wire) != "record" {
		t.Fatalf("fetch = %q, %v; want the healthy mailbox's record", wire, err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("the silent mailbox delayed the fetch by %v", time.Since(start))
	}
}
