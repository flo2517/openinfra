package tenantdbkeys

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// The vectors are shared with the Rust side: protocol/testdata/managed-database-resource-vectors.json.
func TestDatabaseResourceIDMatchesTheSharedVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../protocol/testdata/managed-database-resource-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []struct {
			Name       string `json:"name"`
			Genesis    string `json:"genesis"`
			GroupID    string `json:"group_id"`
			ResourceID string `json:"resource_id"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, c := range doc.Cases {
		var genesis, group [32]byte
		g, _ := hex.DecodeString(c.Genesis)
		copy(genesis[:], g)
		id, _ := hex.DecodeString(c.GroupID)
		copy(group[:], id)
		got := hex.EncodeToString(func() []byte { r := DatabaseResourceID(genesis, group); return r[:] }())
		if got != c.ResourceID {
			t.Errorf("case %s: got %s want %s", c.Name, got, c.ResourceID)
		}
	}
}

func TestCheckGroupIDRefusesEmptyShortAndZero(t *testing.T) {
	if _, err := CheckGroupID(nil); err == nil {
		t.Error("empty accepted")
	}
	if _, err := CheckGroupID(make([]byte, 31)); err == nil {
		t.Error("short accepted")
	}
	if _, err := CheckGroupID(make([]byte, 32)); err == nil {
		t.Error("all-zero accepted")
	}
}
