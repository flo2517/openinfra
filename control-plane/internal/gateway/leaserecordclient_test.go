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
	wire, err := c.Fetch(context.Background(), 7, 1, func([]byte) (uint64, bool) { return 0, true })
	if err != nil || string(wire) != "record" {
		t.Fatalf("fetch = %q, %v; want the healthy mailbox's record", wire, err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("the silent mailbox delayed the fetch by %v", time.Since(start))
	}
}

// GC19: a fast mailbox with an older valid record does not win over a slower one with a newer one.
func TestAFastOlderRecordDoesNotWinOverANewerOne(t *testing.T) {
	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("1")) }))
	defer fast.Close()
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		_, _ = w.Write([]byte("2"))
	}))
	defer slow.Close()
	_, priv, _ := ed25519.GenerateKey(nil)
	c := LeaseRecordClient{HTTP: &http.Client{Timeout: 5 * time.Second}, Dev: true, Key: priv, Mailboxes: []string{fast.URL, slow.URL}}
	rank := func(w []byte) (uint64, bool) { return uint64(w[0] - '0'), true }
	wire, err := c.Fetch(context.Background(), 7, 1, rank)
	if err != nil || string(wire) != "2" {
		t.Fatalf("fetch = %q, %v; want the newer record \"2\"", wire, err)
	}
}

// GC19: when every answer arrives early, the fetch does not wait for the deadline.
func TestAllAnswersEarlyEndTheWaitAtOnce(t *testing.T) {
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("1")) }))
	defer a.Close()
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("2")) }))
	defer b.Close()
	_, priv, _ := ed25519.GenerateKey(nil)
	c := LeaseRecordClient{HTTP: &http.Client{Timeout: 5 * time.Second}, Dev: true, Key: priv, Mailboxes: []string{a.URL, b.URL}}
	start := time.Now()
	if _, err := c.Fetch(context.Background(), 7, 1, func([]byte) (uint64, bool) { return 0, true }); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) >= RecordWait {
		t.Fatalf("the fetch waited %v although every answer had arrived", time.Since(start))
	}
}

// GC20: when every mailbox answers after a second, the record is still taken. The wait
// starts at the first verified answer, not at the start of the fetch.
func TestSlowMailboxesStillGiveTheRecord(t *testing.T) {
	slow := func() *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(1500 * time.Millisecond)
			_, _ = w.Write([]byte("1"))
		}))
	}
	a, b := slow(), slow()
	defer a.Close()
	defer b.Close()
	_, priv, _ := ed25519.GenerateKey(nil)
	c := LeaseRecordClient{HTTP: &http.Client{Timeout: 5 * time.Second}, Dev: true, Key: priv, Mailboxes: []string{a.URL, b.URL}}
	wire, err := c.Fetch(context.Background(), 7, 1, func([]byte) (uint64, bool) { return 1, true })
	if err != nil || string(wire) != "1" {
		t.Fatalf("fetch = %q, %v; want the record once the mailboxes answer", wire, err)
	}
}

// GC20: a silent set of mailboxes ends at the overall limit, not at a multiple of it.
func TestSilentMailboxesEndAtTheLimit(t *testing.T) {
	silent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer silent.Close()
	_, priv, _ := ed25519.GenerateKey(nil)
	c := LeaseRecordClient{HTTP: &http.Client{Timeout: 10 * time.Second}, Dev: true, Key: priv, Mailboxes: []string{silent.URL}}
	start := time.Now()
	if _, err := c.Fetch(context.Background(), 7, 1, func([]byte) (uint64, bool) { return 0, true }); err == nil {
		t.Fatal("a silent mailbox gave a record")
	}
	if took := time.Since(start); took > RecordLimit+time.Second {
		t.Fatalf("the fetch took %v; the limit is %v", took, RecordLimit)
	}
}
