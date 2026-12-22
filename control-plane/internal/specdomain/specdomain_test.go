package specdomain

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// The vectors are shared with the Rust Agent (agent-chain testdata).
func TestSharedSpecHashVectorsMatchTheRustSide(t *testing.T) {
	raw, err := os.ReadFile("../../../provider-agent/crates/agent-chain/testdata/spec-hash-v2-v3.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []struct {
			Name        string `json:"name"`
			SpecHex     string `json:"spec_hex"`
			HasDatabase bool   `json:"has_database"`
			Hash        string `json:"hash"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, c := range doc.Cases {
		spec, err := hex.DecodeString(c.SpecHex)
		if err != nil {
			t.Fatal(err)
		}
		fields := []uint32{}
		if c.HasDatabase {
			fields = []uint32{19}
		}
		got := SpecHash(spec, fields)
		if hex.EncodeToString(got[:]) != c.Hash {
			t.Fatalf("%s: got %x want %s", c.Name, got, c.Hash)
		}
	}
}

// v2 specs (no must-understand field) keep the v2 commitment exactly as before.
func TestSpecWithoutMustUnderstandFieldsStaysV2(t *testing.T) {
	spec := []byte("plain-spec")
	if NeedsV3([]uint32{1, 2, 16}) {
		t.Fatal("fields 1, 2, 16 must not force v3")
	}
	v2 := SpecHash(spec, []uint32{1, 2, 16})
	if v2 != SpecHash(spec, nil) {
		t.Fatal("empty and non-must-understand field lists must give the same v2 hash")
	}
}

func TestEachMustUnderstandFieldSwitchesToV3(t *testing.T) {
	spec := []byte("spec")
	v2 := SpecHash(spec, nil)
	for _, f := range MustUnderstandFields {
		if !NeedsV3([]uint32{f}) {
			t.Fatalf("field %d must need v3", f)
		}
		if SpecHash(spec, []uint32{f}) == v2 {
			t.Fatalf("field %d must commit under v3, not v2", f)
		}
	}
}
