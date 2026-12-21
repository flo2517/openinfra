package tenantclient

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The vectors are shared with the Rust pallet test (blockchain/pallets/
// queue-registry). Regenerating them is a deliberate act: both sides must agree.
type queueHashVector struct {
	Name           string `json:"name"`
	QueueIDHex     string `json:"queue_id_hex"`
	OwnerHex       string `json:"owner_hex"`
	ReplicaSetHex  string `json:"replica_set_hex"`
	PolicyHex      string `json:"policy_hex"`
	QueueIDHashHex string `json:"queue_id_hash_hex"`
	CommitmentHex  string `json:"commitment_hex"`
}

func decodeHex32(t *testing.T, s string) [32]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("bad 32-byte hex %q: %v", s, err)
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func TestQueueHashVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "queue-registry-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors []queueHashVector
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range vectors {
		queueID, err := hex.DecodeString(v.QueueIDHex)
		if err != nil {
			t.Fatal(err)
		}
		owner := decodeHex32(t, v.OwnerHex)
		id := QueueIDHash(owner, queueID)
		if got := hex.EncodeToString(id[:]); got != v.QueueIDHashHex {
			t.Errorf("%s: queue_id_hash = %s, want %s", v.Name, got, v.QueueIDHashHex)
		}
		c := QueueCommitment(queueID, owner, decodeHex32(t, v.ReplicaSetHex), decodeHex32(t, v.PolicyHex))
		if got := hex.EncodeToString(c[:]); got != v.CommitmentHex {
			t.Errorf("%s: commitment = %s, want %s", v.Name, got, v.CommitmentHex)
		}
	}
}
