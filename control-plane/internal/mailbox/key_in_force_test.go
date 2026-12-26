package mailbox

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// A customer who changed the key that acts for the account: the new key delivers the sealed spec, the replaced key
// is refused at the first head that holds the change (ADR-045 Amendment 12, slice 1).
func TestPutFollowsTheKeyInForceAfterAKeyChange(t *testing.T) {
	server, validator, store, _ := testServer(t)
	account := testConsumerAccount()
	validator.withLeaseAndConsumer(60, LeaseStateCreated, false, account)
	newSeed := [32]byte{0x21}
	newKey := ed25519.NewKeyFromSeed(newSeed[:])
	var newPub [32]byte
	copy(newPub[:], newKey.Public().(ed25519.PublicKey))

	// Before the change the account's own key delivers.
	envelope := validEnvelope()
	if rec := putWithSignature(server, 60, envelope, consumerSignature(testKey(), testGenesis, 60, envelope)); rec.Code != http.StatusOK {
		t.Fatalf("before the change: got %d, want 200", rec.Code)
	}
	store.Delete(60)

	validator.setKeyInForce(account, newPub)
	if rec := putWithSignature(server, 60, envelope, consumerSignature(testKey(), testGenesis, 60, envelope)); rec.Code != http.StatusForbidden {
		t.Fatalf("the replaced key after the change: got %d, want 403", rec.Code)
	}
	if rec := putWithSignature(server, 60, envelope, consumerSignature(newKey, testGenesis, 60, envelope)); rec.Code != http.StatusOK {
		t.Fatalf("the key in force after the change: got %d, want 200", rec.Code)
	}
}

// An envelope held under the replaced key does not block the key in force, and an envelope nobody replaces
// stays: a second PUT under the same key is still a conflict.
func TestAnEnvelopeHeldUnderTheReplacedKeyIsReplaced(t *testing.T) {
	server, validator, store, _ := testServer(t)
	account := testConsumerAccount()
	validator.withLeaseAndConsumer(61, LeaseStateCreated, false, account)
	newSeed := [32]byte{0x22}
	newKey := ed25519.NewKeyFromSeed(newSeed[:])
	var newPub [32]byte
	copy(newPub[:], newKey.Public().(ed25519.PublicKey))

	old := validEnvelope()
	if rec := putWithSignature(server, 61, old, consumerSignature(testKey(), testGenesis, 61, old)); rec.Code != http.StatusOK {
		t.Fatalf("the old key's envelope: got %d, want 200", rec.Code)
	}
	validator.setKeyInForce(account, newPub)
	replacement := append(validEnvelope(), 0x01)
	if rec := putWithSignature(server, 61, replacement, consumerSignature(newKey, testGenesis, 61, replacement)); rec.Code != http.StatusOK {
		t.Fatalf("the new key over the old key's envelope: got %d, want 200", rec.Code)
	}
	if held, ok := store.Get(61); !ok || string(held) != string(replacement) {
		t.Fatal("the new key's envelope must replace the old one")
	}
	if rec := putWithSignature(server, 61, replacement, consumerSignature(newKey, testGenesis, 61, replacement)); rec.Code != http.StatusConflict {
		t.Fatalf("a second envelope under the same key: got %d, want 409", rec.Code)
	}
}

// A failed read of the key in force is a refusal that can be tried again (503), never the account's own key.
func TestAFailedKeyReadRefusesTheDelivery(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLeaseAndConsumer(62, LeaseStateCreated, false, testConsumerAccount())
	validator.keyReadFails = true
	envelope := validEnvelope()
	if rec := putWithSignature(server, 62, envelope, consumerSignature(testKey(), testGenesis, 62, envelope)); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("a failed key read: got %d, want 503", rec.Code)
	}
}

// keyInForceAt: an absent entry is the account itself (never changed its key); a 32-byte entry is the key; any other
// length is an error, never the account.
func TestKeyInForceReadsTheEntryAtTheHead(t *testing.T) {
	account := testConsumerAccount()
	newPub := [32]byte{0x33}
	for _, tc := range []struct {
		name    string
		value   string // "" = absent
		want    [32]byte
		wantErr bool
	}{
		{name: "absent", want: account},
		{name: "replaced", value: "0x" + hex.EncodeToString(newPub[:]), want: newPub},
		{name: "short", value: "0x" + hex.EncodeToString(make([]byte, 31)), wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				var result any
				switch req.Method {
				case "chain_getFinalizedHead":
					result = "0x" + strings.Repeat("07", 32)
				case "state_getStorage":
					if tc.value != "" {
						result = tc.value
					}
				default:
					http.Error(w, "unexpected "+req.Method, http.StatusBadRequest)
					return
				}
				raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
				_, _ = w.Write(raw)
			}))
			defer srv.Close()
			rpc, err := blockchainbridge.NewRPCClient(srv.URL, &http.Client{Timeout: 5 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			head, err := rpc.FinalizedHead(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			got, err := keyInForceAt(context.Background(), rpc, head, account)
			if tc.wantErr {
				if err == nil {
					t.Fatal("a malformed entry must be an error, not the account's key")
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("keyInForceAt = %x, %v; want %x", got, err, tc.want)
			}
		})
	}
}

// Secret updates: an update held under the replaced key does not block a lower version of the new key.
func TestASecretUpdateUnderTheReplacedKeyDoesNotBlockTheNewKey(t *testing.T) {
	store := NewSecretUpdateStore()
	consumer := [32]byte{0x40}
	oldKey, newKey := [32]byte{0x41}, [32]byte{0x42}
	secretID := [32]byte{0x43}
	if err := store.PutFor(70, consumer, oldKey, secretID, 9, 100, []byte("sig"), []byte("env")); err != nil {
		t.Fatal(err)
	}
	if err := store.PutFor(70, consumer, newKey, secretID, 1, 100, []byte("sig"), []byte("env2")); err != nil {
		t.Fatalf("the new key's update was blocked by the replaced key's version: %v", err)
	}
	if held, ok := store.Get(70, secretID); !ok || held.Version != 1 {
		t.Fatalf("the new key's update must be held, got %+v %v", held, ok)
	}
	if err := store.PutFor(70, consumer, newKey, secretID, 1, 100, []byte("sig"), []byte("env2")); err != ErrUpdateStale {
		t.Fatalf("the same key at the same version: got %v, want ErrUpdateStale", err)
	}
}

// Snapshot orders: a waiting order of the replaced key is dropped, the highest sequence stays, and a new
// key's order goes above it.
func TestAWaitingOrderOfTheReplacedKeyIsDropped(t *testing.T) {
	store, err := NewDurableSnapshotOrderStore(4, t.TempDir()+"/highest.log")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	consumer := [32]byte{0x50}
	oldKey, newKey := [32]byte{0x51}, [32]byte{0x52}
	if _, err := store.PutFor(80, consumer, oldKey, 1, []byte("old-1"), 10); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutFor(80, consumer, newKey, 2, []byte("new-2"), 10); err != nil {
		t.Fatalf("the new key's order was refused: %v", err)
	}
	// The replaced key's own refusal is the handler's signature check (tested over HTTP); the store keeps only what it is given.
	if _, err := store.PutFor(80, consumer, newKey, 1, []byte("new-1"), 10); err == nil {
		t.Fatal("a sequence at or below the recorded highest must not be reused")
	}
}
