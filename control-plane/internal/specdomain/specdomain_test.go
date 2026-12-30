package specdomain

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

// The shared vectors, read by Rust (agent-chain codec.rs) and Go alike.
type vectorCase struct {
	Name            string  `json:"name"`
	SpecHex         string  `json:"spec_hex"`
	Domain          *string `json:"domain"`
	Hash            string  `json:"hash"`
	Admit           string  `json:"admit"`
	RefusalContains *string `json:"refusal_contains"`
}

type vectorFile struct {
	SaltBytes       int                `json:"salt_bytes"`
	SupportedFields []protowire.Number `json:"supported_fields"`
	Cases           []vectorCase       `json:"cases"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("../../../provider-agent/crates/agent-chain/testdata/spec-commitment-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc vectorFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestSharedVectorsPassThroughTheOneCommitmentAndAdmission(t *testing.T) {
	doc := loadVectors(t)
	if doc.SaltBytes != SaltBytes {
		t.Fatalf("the vectors use a %d-byte salt; the code uses %d", doc.SaltBytes, SaltBytes)
	}
	for _, c := range doc.Cases {
		spec, err := hex.DecodeString(c.SpecHex)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Commitment(spec)
		if c.Domain == nil {
			if err == nil {
				t.Fatalf("%s: a malformed spec has no commitment", c.Name)
			}
			if c.RefusalContains != nil && !strings.Contains(err.Error(), *c.RefusalContains) {
				t.Fatalf("%s: %v", c.Name, err)
			}
		} else {
			if err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
			if hex.EncodeToString(got[:]) != c.Hash {
				t.Fatalf("%s: got %x want %s", c.Name, got, c.Hash)
			}
		}
		admitErr := Admit(spec, doc.SupportedFields)
		if c.Admit == "accept" {
			if admitErr != nil {
				t.Fatalf("%s: %v", c.Name, admitErr)
			}
		} else {
			if admitErr == nil {
				t.Fatalf("%s: a refused spec was admitted", c.Name)
			}
			if c.RefusalContains != nil && !strings.Contains(admitErr.Error(), *c.RefusalContains) {
				t.Fatalf("%s: %v", c.Name, admitErr)
			}
		}
	}
}

func TestAV3SpecNeverGetsTheV2Commitment(t *testing.T) {
	salt := make([]byte, SaltBytes)
	layered := append(append([]byte{}, salt...), 0x0a, 0x01, 'x', 0x8a, 0x01, 0x00)
	v3, err := Commitment(layered)
	if err != nil {
		t.Fatal(err)
	}
	plain := append(append([]byte{}, salt...), 0x0a, 0x01, 'x')
	v2, _ := Commitment(plain)
	if v3 == v2 {
		t.Fatal("the domains must differ for the same bytes")
	}
}

func TestShortSpecHasNoCommitment(t *testing.T) {
	if _, err := Commitment([]byte{0x0a, 0x01, 'x'}); err == nil {
		t.Fatal("a spec shorter than its salt has no commitment")
	}
}

// TestSharedDatabaseBlockVectorsMatchTheRustScan reads the vectors the Rust codec test also
// reads (agent-chain testdata/database-block-vectors.json). A field added on one side only
// makes that side's test fail.
func TestSharedDatabaseBlockVectorsMatchTheRustScan(t *testing.T) {
	raw, err := os.ReadFile("../../../provider-agent/crates/agent-chain/testdata/database-block-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		OuterField protowire.Number `json:"outer_field"`
		Cases      []struct {
			Name       string             `json:"name"`
			PayloadHex string             `json:"payload_hex"`
			Nested     []protowire.Number `json:"nested"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, c := range doc.Cases {
		payload, err := hex.DecodeString(c.PayloadHex)
		if err != nil {
			t.Fatal(err)
		}
		got, err := NestedFields(payload, doc.OuterField)
		if c.Nested == nil {
			if err == nil {
				t.Fatalf("%s: a truncated block must fail", c.Name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if len(got) != len(c.Nested) {
			t.Fatalf("%s: got %v, want %v", c.Name, got, c.Nested)
		}
		for i := range got {
			if got[i] != c.Nested[i] {
				t.Fatalf("%s: got %v, want %v", c.Name, got, c.Nested)
			}
		}
	}
}
