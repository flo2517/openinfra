package tenantclient

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// The vectors are checked by an independent blake2b computation as well; the
// Rust side (if it ever computes ids) must reproduce the same values.
func TestQueueIDFromNonceVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/queue-raw-id-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Domain  string `json:"domain"`
		Vectors []struct {
			Owner   string `json:"owner"`
			Nonce   string `json:"nonce"`
			QueueID string `json:"queue_id"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if f.Domain != QueueRawIDDomain {
		t.Fatalf("domain %q, want %q", f.Domain, QueueRawIDDomain)
	}
	for _, v := range f.Vectors {
		var owner, nonce [32]byte
		o, _ := hex.DecodeString(v.Owner)
		n, _ := hex.DecodeString(v.Nonce)
		copy(owner[:], o)
		copy(nonce[:], n)
		got := QueueIDFromNonce(owner, nonce)
		if hex.EncodeToString(got[:]) != v.QueueID {
			t.Fatalf("owner %s nonce %s: id %x, want %s", v.Owner, v.Nonce, got, v.QueueID)
		}
	}
}

// Two owners with the same nonce get two ids.
func TestQueueIDDependsOnTheOwner(t *testing.T) {
	var a, b, nonce [32]byte
	a[0], b[0] = 1, 2
	if QueueIDFromNonce(a, nonce) == QueueIDFromNonce(b, nonce) {
		t.Fatal("two owners must not share an id for the same nonce")
	}
}
