package tenantclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// A key rotated in for a customer's account signs for that account: the call is wrapped in Keys.act_as(account, call),
// and the nonce and the signature stay the new key's. Without the wrap the chain reads the call as the new key's own,
// and a lease the customer opened before the rotation is refused.
func TestRotatedKeySubmitsForItsAccount(t *testing.T) {
	oldSeed := bytes.Repeat([]byte{1}, 32)
	newSeed := bytes.Repeat([]byte{2}, 32)
	oldAccount, _ := AccountFromSeed(oldSeed)
	newAccount, _ := AccountFromSeed(newSeed)
	chain := newFakeChain()
	chain.storage[blockchainbridge.MapStorageKey("Keys", "IdentityOfKey", newAccount[:])] = oldAccount[:]
	chain.storage[blockchainbridge.MapStorageKey("Keys", "CurrentKey", oldAccount[:])] = newAccount[:]
	server := httptest.NewServer(chain.handler())
	defer server.Close()
	client, err := NewClient(server.URL, newSeed, &http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	call := EncodeRequestCompletionCall(7)
	// Without ActForItsAccount the command's checks are made for the key itself: refused before signing.
	if _, err := client.SubmitCall(context.Background(), call); !errors.Is(err, ErrActsForAnotherAccount) || len(chain.submitted) != 0 {
		t.Fatalf("a rotated key was used as its own account: %v, %d submitted", err, len(chain.submitted))
	}
	if err := client.ActForItsAccount(context.Background()); err != nil {
		t.Fatal(err)
	}
	if client.Account() != oldAccount {
		t.Fatalf("the client acts for %x, want the customer's account %x", client.Account(), oldAccount)
	}
	if _, err := client.SubmitCall(context.Background(), call); err != nil {
		t.Fatalf("the rotated key's call was refused: %v", err)
	}
	wrapped := append([]byte{27, 0}, oldAccount[:]...) // Keys pallet index, act_as call index, the account
	wrapped = append(wrapped, call...)
	if len(chain.submitted) != 1 {
		t.Fatalf("submitted %d extrinsics, want 1", len(chain.submitted))
	}
	if !strings.Contains(chain.submitted[0], hex.EncodeToString(wrapped)) {
		t.Fatalf("the extrinsic does not act for the customer's account: the call is not wrapped in act_as")
	}
}

// The old key, after its rotation, is not the account's present key: the client refuses before it sends anything.
func TestRotatedOutKeyIsRefusedBeforeSending(t *testing.T) {
	oldSeed := bytes.Repeat([]byte{1}, 32)
	newSeed := bytes.Repeat([]byte{2}, 32)
	oldAccount, _ := AccountFromSeed(oldSeed)
	newAccount, _ := AccountFromSeed(newSeed)
	chain := newFakeChain()
	chain.storage[blockchainbridge.MapStorageKey("Keys", "CurrentKey", oldAccount[:])] = newAccount[:]
	server := httptest.NewServer(chain.handler())
	defer server.Close()
	client, err := NewClient(server.URL, oldSeed, &http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := client.SubmitCall(context.Background(), EncodeRequestCompletionCall(7)); err == nil {
		t.Fatal("the rotated-out key signed a call")
	}
	if len(chain.submitted) != 0 {
		t.Fatalf("the rotated-out key submitted %d extrinsics, want none", len(chain.submitted))
	}
}

// The customer's lease, opened before the rotation, is stopped by the rotated-in key: the request_completion is
// wrapped in act_as for the customer's account, and the stop reads the lease as finished.
func TestRotatedKeyStopsALeaseOpenedBeforeTheRotation(t *testing.T) {
	const leaseID = 9
	oldSeed := bytes.Repeat([]byte{1}, 32)
	newSeed := bytes.Repeat([]byte{2}, 32)
	oldAccount, _ := AccountFromSeed(oldSeed)
	newAccount, _ := AccountFromSeed(newSeed)
	leaseKey := blockchainbridge.LeaseStorageKey(leaseID)
	record := func(state byte, end uint32) []byte {
		out := make([]byte, 105)
		binary.LittleEndian.PutUint32(out[100:104], end)
		out[104] = state
		return out
	}
	chain := newFakeChain()
	chain.storage[blockchainbridge.MapStorageKey("Keys", "IdentityOfKey", newAccount[:])] = oldAccount[:]
	chain.storage[blockchainbridge.MapStorageKey("Keys", "CurrentKey", oldAccount[:])] = newAccount[:]
	chain.storage[leaseKey] = record(LeaseStateActive, 500)
	chain.onSubmit = func(f *fakeChain) { f.storage[leaseKey] = record(LeaseStateCompleted, 100) }
	server := httptest.NewServer(chain.handler())
	defer server.Close()
	client, err := NewClient(server.URL, newSeed, &http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	if err := client.ActForItsAccount(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := client.Stop(context.Background(), leaseID, 10*time.Second)
	if err != nil {
		t.Fatalf("the rotated key could not stop the customer's lease: %v", err)
	}
	if got != StopCompleted {
		t.Fatalf("outcome = %v, want %v", got, StopCompleted)
	}
	wrapped := append([]byte{27, 0}, oldAccount[:]...)
	wrapped = append(wrapped, EncodeRequestCompletionCall(leaseID)...)
	if len(chain.submitted) != 1 || !strings.Contains(chain.submitted[0], hex.EncodeToString(wrapped)) {
		t.Fatalf("the stop was not sent for the customer's account (%d submitted)", len(chain.submitted))
	}
}

// A workload's envelope is still accepted only under the account's first key, so an order from a rotated key would be
// paid and never delivered. It is refused before anything is signed, whether or not the client acts for the account.
func TestARotatedKeyOrdersForItsAccountAndIsNotRefusedBeforeTheChecks(t *testing.T) {
	newSeed := bytes.Repeat([]byte{2}, 32)
	oldAccount, _ := AccountFromSeed(bytes.Repeat([]byte{1}, 32))
	newAccount, _ := AccountFromSeed(newSeed)
	for _, acts := range []bool{false, true} {
		chain := newFakeChain()
		chain.storage[blockchainbridge.MapStorageKey("Keys", "IdentityOfKey", newAccount[:])] = oldAccount[:]
		chain.storage[blockchainbridge.MapStorageKey("Keys", "CurrentKey", oldAccount[:])] = newAccount[:]
		server := httptest.NewServer(chain.handler())
		client, err := NewClient(server.URL, newSeed, &http.Client{Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if acts {
			if err := client.ActForItsAccount(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		// The order is no longer refused for its rotation: it stops at the spec's own checks, which
		// fail for empty options, and nothing is submitted.
		_, err = Submit(context.Background(), client, SubmitOptions{})
		if errors.Is(err, ErrActsForAnotherAccount) || len(chain.submitted) != 0 {
			t.Errorf("Submit (acts for its account: %v): %v, %d submitted", acts, err, len(chain.submitted))
		}
		_, err = SubmitGroup(context.Background(), client, GroupSubmitOptions{
			Replicas: []SpecInputs{groupSpec("11111111-2222-4333-8444-555555555555")},
			Salts:    [][]byte{bytes.Repeat([]byte{3}, SaltLen)},
			Params:   groupParams("http://127.0.0.1:1"),
		})
		if errors.Is(err, ErrActsForAnotherAccount) || len(chain.submitted) != 0 {
			t.Errorf("SubmitGroup (acts for its account: %v): %v, %d submitted", acts, err, len(chain.submitted))
		}
		server.Close()
	}
}
