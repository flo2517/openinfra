package tenantsnapshot

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// TestVolumeIDMatchesSharedVectors reads the vectors that the Rust Agent also checks.
func TestVolumeIDMatchesSharedVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../sdk/vectors/snapshot-volume-id.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []struct {
			VolumeUUID  string `json:"volume_uuid"`
			VolumeIDHex string `json:"volume_id_hex"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) < 3 {
		t.Fatalf("the vectors file has %d cases, want at least 3", len(doc.Cases))
	}
	for _, c := range doc.Cases {
		got := VolumeID(c.VolumeUUID)
		if hex.EncodeToString(got[:]) != c.VolumeIDHex {
			t.Errorf("uuid %s: got %x, want %s", c.VolumeUUID, got, c.VolumeIDHex)
		}
	}
}
