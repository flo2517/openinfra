package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/envelopesig"
	"github.com/openinfra/network/pkg/tenantclient"
)

// mailboxRecorder answers the first PUT with a server error and the next ones with 200, and keeps what it got.
type mailboxRecorder struct {
	puts       int
	bodies     [][]byte
	signatures []string
}

func (m *mailboxRecorder) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		m.puts++
		m.bodies = append(m.bodies, body)
		m.signatures = append(m.signatures, r.Header.Get(envelopesig.SignatureHeader))
		if m.puts == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func samplePending(locator string) pendingDelivery {
	return pendingDelivery{LeaseID: 7, Envelope: []byte("sealed for the provider"), Signature: []byte("consumer signature"), Locators: []string{locator}}
}

// A failed delivery keeps the envelope; the rerun delivers that same envelope once, pays nothing and schedules nothing.
func TestAFailedDeliveryIsRedeliveredByTheRerunOnce(t *testing.T) {
	m := &mailboxRecorder{}
	srv := m.serve(t)
	path := filepath.Join(t.TempDir(), "logs-delivery-w.json")
	p := samplePending(srv.URL)
	if err := savePendingDelivery(path, p); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the pending envelope is not private: %v %v", fi, err)
	}
	if results := p.redeliver(context.Background(), nil); deliveredAll(results) {
		t.Fatal("the first PUT passed")
	}
	if _, ok, err := loadPendingDelivery(path); err != nil || !ok {
		t.Fatalf("the envelope is gone after a failed delivery: %v", err)
	}
	if err := redeliverHeldLease(heldLeaseError{lease: 7, workload: "w", record: "r"}, path, "", srv.URL, nil); err != nil {
		t.Fatalf("the rerun did not deliver: %v", err)
	}
	if m.puts != 2 {
		t.Fatalf("the envelope was PUT %d times, want 2 (the failed one and the rerun)", m.puts)
	}
	if !bytes.Equal(m.bodies[1], p.Envelope) || m.signatures[1] != m.signatures[0] {
		t.Fatal("the rerun did not send the saved envelope with its saved signature")
	}
	if _, ok, _ := loadPendingDelivery(path); ok {
		t.Fatal("the envelope is still pending after it was delivered")
	}
}

// After a success, a rerun refuses: nothing is pending, nothing is PUT, nothing is paid.
func TestARerunAfterASuccessDoesNothing(t *testing.T) {
	m := &mailboxRecorder{puts: 1}
	srv := m.serve(t)
	path := filepath.Join(t.TempDir(), "logs-delivery-w.json")
	err := redeliverHeldLease(heldLeaseError{lease: 7, workload: "w", record: "r"}, path, "", srv.URL, nil)
	var held heldLeaseError
	if !errors.As(err, &held) {
		t.Fatalf("a rerun with nothing pending did not refuse: %v", err)
	}
	if m.puts != 1 {
		t.Fatalf("a rerun PUT the envelope again: %d", m.puts)
	}
}

// A pending envelope of another lease is never delivered for this one.
func TestAPendingEnvelopeOfAnotherLeaseIsNotDelivered(t *testing.T) {
	m := &mailboxRecorder{puts: 1}
	srv := m.serve(t)
	path := filepath.Join(t.TempDir(), "logs-delivery-w.json")
	if err := savePendingDelivery(path, samplePending(srv.URL)); err != nil {
		t.Fatal(err)
	}
	err := redeliverHeldLease(heldLeaseError{lease: 8, workload: "w", record: "r"}, path, "", srv.URL, nil)
	var held heldLeaseError
	if !errors.As(err, &held) || m.puts != 1 {
		t.Fatalf("another lease's envelope was delivered: %v (puts %d)", err, m.puts)
	}
}

// A rerun whose PUT still fails keeps the envelope pending and says so.
func TestARerunThatStillFailsKeepsTheEnvelope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	path := filepath.Join(t.TempDir(), "logs-delivery-w.json")
	if err := savePendingDelivery(path, samplePending(srv.URL)); err != nil {
		t.Fatal(err)
	}
	if err := redeliverHeldLease(heldLeaseError{lease: 7, workload: "w", record: "r"}, path, "", srv.URL, nil); err == nil {
		t.Fatal("a rerun that is still refused reported success")
	}
	if _, ok, _ := loadPendingDelivery(path); !ok {
		t.Fatal("the envelope was removed although it is not delivered")
	}
}

// An envelope that was never made is refused on the rerun: nothing is sent, nothing is said delivered.
func TestAnEmptyPendingEnvelopeIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs-delivery-w.json")
	if err := savePendingDelivery(path, pendingDelivery{LeaseID: 7, Locators: []string{"http://127.0.0.1:1"}}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := loadPendingDelivery(path); err == nil || ok {
		t.Fatalf("an empty pending envelope was accepted: %v", err)
	}
}

// An ended lease, a lease that is not on the chain, or another account's lease is refused before any PUT: a 409
// from a mailbox would otherwise be taken for delivered.
func TestALeaseThatNeverRunsIsRefusedBeforeAnySend(t *testing.T) {
	var me [32]byte
	me[0] = 1
	var other [32]byte
	other[0] = 2
	ended := tenantclient.FinalizedLease{Consumer: me, State: tenantclient.LeaseStateCompleted}
	if err := checkLeaseDeliverable(ended, true, me, 7); err == nil || !strings.Contains(err.Error(), "refund") {
		t.Fatalf("an ended lease passed or gave no refund command: %v", err)
	}
	if err := checkLeaseDeliverable(tenantclient.FinalizedLease{}, false, me, 7); err == nil {
		t.Fatal("a lease that is not on the chain passed")
	}
	if err := checkLeaseDeliverable(tenantclient.FinalizedLease{Consumer: other, State: tenantclient.LeaseStateCreated}, true, me, 7); err == nil {
		t.Fatal("another account's lease passed")
	}
	if err := checkLeaseDeliverable(tenantclient.FinalizedLease{Consumer: me, State: tenantclient.LeaseStateCreated}, true, me, 7); err != nil {
		t.Fatalf("a placed lease that has not started was refused: %v", err)
	}
}

// After a delivery the rerun issues the log grant, and a failed grant is an error with its exit, never a success.
func TestTheRerunIssuesTheGrantAfterDelivery(t *testing.T) {
	m := &mailboxRecorder{puts: 1}
	srv := m.serve(t)
	path := filepath.Join(t.TempDir(), "logs-delivery-w.json")
	if err := savePendingDelivery(path, samplePending(srv.URL)); err != nil {
		t.Fatal(err)
	}
	granted := 0
	err := redeliverHeldLease(heldLeaseError{lease: 7, workload: "w", record: "r"}, path, "", srv.URL, func(lease uint64) error {
		granted++
		if lease != 7 {
			t.Fatalf("the grant is for lease %d", lease)
		}
		return errors.New("grant refused")
	})
	if err == nil || granted != 1 {
		t.Fatalf("the grant was not issued, or its failure was hidden: %v (granted %d)", err, granted)
	}
}

// A lease that has ended is named with its refund, never with a rerun; any other cause is shown and a rerun advised.
func TestAnUnmadeEnvelopeNamesItsCause(t *testing.T) {
	ended := unmadeEnvelopeError(7, "w", fmt.Errorf("%w: lease 7", tenantclient.ErrLeaseEnded))
	if !strings.Contains(ended.Error(), "refund") || strings.Contains(ended.Error(), "Run again") {
		t.Fatalf("an ended lease is told to rerun: %v", ended)
	}
	other := unmadeEnvelopeError(7, "w", errors.New("provider has no encryption key"))
	if !strings.Contains(other.Error(), "provider has no encryption key") || !strings.Contains(other.Error(), "Run again") {
		t.Fatalf("the cause is hidden: %v", other)
	}
}
