package tenantclient

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The vectors are shared with the Rust pallet test (blockchain/pallets/
// queue-registry/src/vectors.rs). Regenerating them is a deliberate act: both
// sides must agree on every field.
type queueHashVector struct {
	Name       string `json:"name"`
	QueueIDHex string `json:"queue_id_hex"`
	OwnerHex   string `json:"owner_hex"`
	Policy     struct {
		ReplicationFactor uint32 `json:"replication_factor"`
		WriteQuorum       uint32 `json:"write_quorum"`
		RetentionDays     uint32 `json:"retention_days"`
		MaxReceives       uint32 `json:"max_receives"`
	} `json:"policy"`
	PolicyCanonicalHex      string   `json:"policy_canonical_hex"`
	PolicyHashHex           string   `json:"policy_hash_hex"`
	ReplicaIDsHex           []string `json:"replica_ids_hex"`
	ReplicaSetCommitmentHex string   `json:"replica_set_commitment_hex"`
	QueueIDHashHex          string   `json:"queue_id_hash_hex"`
	CommitmentHex           string   `json:"commitment_hex"`
}

func decodeHexStrict(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func decodeHex32(t *testing.T, s string) [32]byte {
	t.Helper()
	b := decodeHexStrict(t, s)
	if len(b) != 32 {
		t.Fatalf("want 32 bytes, got %d", len(b))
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
		p := QueuePolicy{v.Policy.ReplicationFactor, v.Policy.WriteQuorum, v.Policy.RetentionDays, v.Policy.MaxReceives}
		canonical, err := CanonicalPolicy(p)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if got := hex.EncodeToString(canonical); got != v.PolicyCanonicalHex {
			t.Errorf("%s: canonical policy = %s, want %s", v.Name, got, v.PolicyCanonicalHex)
		}
		ph, err := PolicyHash(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(ph[:]); got != v.PolicyHashHex {
			t.Errorf("%s: policy_hash = %s, want %s", v.Name, got, v.PolicyHashHex)
		}
		var ids [][32]byte
		for _, idHex := range v.ReplicaIDsHex {
			ids = append(ids, decodeHex32(t, idHex))
		}
		rsc, err := ReplicaSetCommitment(ids)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if got := hex.EncodeToString(rsc[:]); got != v.ReplicaSetCommitmentHex {
			t.Errorf("%s: replica_set_commitment = %s, want %s", v.Name, got, v.ReplicaSetCommitmentHex)
		}
		queueID := decodeHexStrict(t, v.QueueIDHex)
		owner := decodeHex32(t, v.OwnerHex)
		id := QueueIDHash(owner, queueID)
		if got := hex.EncodeToString(id[:]); got != v.QueueIDHashHex {
			t.Errorf("%s: queue_id_hash = %s, want %s", v.Name, got, v.QueueIDHashHex)
		}
		c := QueueCommitment(queueID, owner, rsc, ph)
		if got := hex.EncodeToString(c[:]); got != v.CommitmentHex {
			t.Errorf("%s: commitment = %s, want %s", v.Name, got, v.CommitmentHex)
		}
	}
}

func TestReplicaSetRefusesDuplicatesAndEmpty(t *testing.T) {
	a := decodeHex32(t, strings.Repeat("0a", 32))
	if _, err := ReplicaSetCommitment([][32]byte{a, a}); err == nil {
		t.Fatal("a duplicate provider must be refused")
	}
	if _, err := ReplicaSetCommitment(nil); err == nil {
		t.Fatal("an empty replica set must be refused")
	}
}

func TestReplicaSetIsOrderIndependent(t *testing.T) {
	a := decodeHex32(t, strings.Repeat("01", 32))
	b := decodeHex32(t, strings.Repeat("02", 32))
	x, err := ReplicaSetCommitment([][32]byte{a, b})
	if err != nil {
		t.Fatal(err)
	}
	y, err := ReplicaSetCommitment([][32]byte{b, a})
	if err != nil {
		t.Fatal(err)
	}
	if x != y {
		t.Fatal("the commitment must not depend on the order given")
	}
}

func TestPolicyValidation(t *testing.T) {
	if _, err := CanonicalPolicy(QueuePolicy{ReplicationFactor: 3, WriteQuorum: 5, RetentionDays: 14, MaxReceives: 3}); err == nil {
		t.Fatal("quorum above the replication factor must be refused")
	}
	if _, err := ParsePolicyList("replication_factor=5\nwrite_quorum=3\nretention_days=14\n"); err == nil {
		t.Fatal("a missing key must be refused")
	}
}
