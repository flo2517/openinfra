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

// The replaced key held every place of the lease, at the highest version and deadline: the new key's own secret still
// gets in. While there is room, an update that nobody replaces stays, and another customer's updates always do.
func TestTheReplacedKeysSecretUpdatesGiveTheirPlacesUp(t *testing.T) {
	store := NewSecretUpdateStore()
	consumer, other := [32]byte{0x40}, [32]byte{0x44}
	oldKey, newKey := [32]byte{0x41}, [32]byte{0x42}
	put := func(lease uint64, account, key [32]byte, secret byte, version uint64) error {
		return store.PutFor(lease, account, key, [32]byte{secret}, version, ^uint64(0), []byte("sig"), []byte("env"))
	}
	if err := put(72, other, other, 1, 1); err != nil {
		t.Fatal(err)
	}
	for i := range MaxSecretsPerLease - 1 {
		if err := put(71, consumer, oldKey, byte(i+1), ^uint64(0)); err != nil {
			t.Fatal(err)
		}
	}
	if err := put(71, consumer, newKey, 0x80, 1); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Get(71, [32]byte{1}); !ok {
		t.Fatal("an update nobody replaces must stay while there is room")
	}
	if err := put(71, consumer, newKey, 0x81, 1); err != nil {
		t.Fatalf("the replaced key's updates kept every place: %v", err)
	}
	if _, ok := store.Get(71, [32]byte{1}); ok {
		t.Fatal("the replaced key's updates must be gone once their places are needed")
	}
	for _, secret := range []byte{0x80, 0x81} {
		if _, ok := store.Get(71, [32]byte{secret}); !ok {
			t.Fatalf("the new key's update %x is gone", secret)
		}
	}
	if _, ok := store.Get(72, [32]byte{1}); !ok {
		t.Fatal("another customer's update was dropped")
	}
	size := len("sig") + len("env")
	if store.Bytes() != 3*size || store.perConsumer[consumer] != 2*size || store.leases[71].bytes != 2*size {
		t.Fatalf("the counts are wrong: %d %d %d", store.Bytes(), store.perConsumer[consumer], store.leases[71].bytes)
	}
}

// The customer's share of bytes was used up by the replaced key on another lease; a refused update drops nothing.
func TestTheReplacedKeysSecretUpdatesGiveTheShareBack(t *testing.T) {
	store := NewSecretUpdateStore()
	consumer := [32]byte{0x40}
	oldKey, newKey := [32]byte{0x41}, [32]byte{0x42}
	store.maxPerConsumer = 100
	if err := store.PutFor(73, consumer, oldKey, [32]byte{1}, 1, 100, nil, make([]byte, 90)); err != nil {
		t.Fatal(err)
	}
	if err := store.PutFor(74, consumer, newKey, [32]byte{1}, 1, 100, nil, make([]byte, 101)); err != ErrSecretShare {
		t.Fatalf("beyond the share: got %v, want ErrSecretShare", err)
	}
	if _, ok := store.Get(73, [32]byte{1}); !ok {
		t.Fatal("a refused update must leave the store as it was")
	}
	if err := store.PutFor(74, consumer, newKey, [32]byte{1}, 1, 100, nil, make([]byte, 90)); err != nil {
		t.Fatalf("the replaced key kept the customer's share: %v", err)
	}
	if store.Bytes() != 90 || len(store.LeaseIDs()) != 1 {
		t.Fatalf("the replaced key's update must be gone: %d bytes, leases %v", store.Bytes(), store.LeaseIDs())
	}
}

// A full store: the lease whose waiting order is replaced keeps its own slot, so the new key's order is taken.
func TestANewKeysOrderTakesTheReplacedOrdersSlotInAFullStore(t *testing.T) {
	store := NewSnapshotOrderStore(1)
	consumer := [32]byte{0x50}
	if _, err := store.PutFor(81, consumer, [32]byte{0x51}, 1, []byte("old-1"), 10); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutFor(81, consumer, [32]byte{0x52}, 2, []byte("new-2"), 10); err != nil {
		t.Fatalf("the new key's order was refused: %v", err)
	}
	if _, held := store.Get(81, 1); held {
		t.Fatal("the replaced key's waiting order must be gone")
	}
}

// An address slot's floors set under the replaced key do not hold back the key in force: its first frame starts again.
func TestAnAddressSlotOfTheReplacedKeyDoesNotHoldBackTheNewKey(t *testing.T) {
	st := NewIngressStore(4, 4)
	account := [32]byte{0x60}
	oldKey, newKey := [32]byte{0x61}, [32]byte{0x62}
	if err := st.PutFor(90, 0, account, oldKey, 7, 1000, []byte("old")); err != nil {
		t.Fatal(err)
	}
	if err := st.PutFor(90, 0, account, newKey, 1, 900, []byte("new")); err != nil {
		t.Fatalf("the new key's first frame was blocked by the replaced key's floors: %v", err)
	}
	if frame, _, held := st.Get(90, 0, 0); !held || string(frame) != "new" {
		t.Fatalf("the new key's frame must be held, got %q %v", frame, held)
	}
}

// A layer part held under the replaced key is replaced whatever its not_after.
func TestALayerPartOfTheReplacedKeyIsReplaced(t *testing.T) {
	st := NewLayersStore(4, 4)
	account := [32]byte{0x70}
	oldKey, newKey := [32]byte{0x71}, [32]byte{0x72}
	if err := st.PutFor(91, []byte("old"), 5000, account, oldKey); err != nil {
		t.Fatal(err)
	}
	if err := st.PutFor(91, []byte("new"), 4000, account, newKey); err != nil {
		t.Fatalf("the new key's part was blocked by the replaced key's not_after: %v", err)
	}
	if err := st.PutFor(91, []byte("again"), 4000, account, newKey); err != ErrLayersNotLater {
		t.Fatalf("the same key at the same not_after: got %v, want ErrLayersNotLater", err)
	}
}
