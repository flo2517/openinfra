package tenantobjects

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The provider key statement leaf is one name shape under the lease's provider-key folder; anything else
// there, and any statement over the size bound, is refused.
func TestAStatementLeafIsTheOnlyNameUnderTheProviderKeyFolder(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	good := "observation/42/provider-key/00000000000000000007-" + digest + ".statement"
	if !StatementName(42, good) {
		t.Fatalf("%q must be a statement leaf", good)
	}
	for _, name := range []string{
		"observation/43/provider-key/00000000000000000007-" + digest + ".statement",
		"observation/42/provider-key/7-" + digest + ".statement",
		"observation/42/provider-key/00000000000000000007-" + strings.ToUpper(digest) + ".statement",
		"observation/42/provider-key/00000000000000000007-" + digest + ".sealed",
		"observation/42/provider-key/statement-v1.bin",
		"observation/42/provider-key/x/00000000000000000007-" + digest + ".statement",
	} {
		if StatementName(42, name) {
			t.Fatalf("%q must not be a statement leaf", name)
		}
	}
	terms := WriteTerms{Lease: 42, Streams: 0b001, MaxDayBytes: 1 << 30, MaxTotalBytes: 1 << 30, ExpiryHeight: 1000}
	if err := CheckWritePut(terms, good, 100, 10, 0, 0); err != nil {
		t.Fatalf("a statement under a grant with a stream: %v", err)
	}
	if err := CheckWritePut(terms, good, MaxStatementBytes+1, 10, 0, 0); err == nil {
		t.Fatal("an oversized statement must be refused")
	}
	none := terms
	none.Streams = 0
	if err := CheckWritePut(none, good, 100, 10, 0, 0); err == nil {
		t.Fatal("a statement needs a grant with a stream")
	}
}

// The writer and the storage node agree on the statement names of the shared vectors.
func TestStatementNamesFollowTheSharedVectors(t *testing.T) {
	blob, err := os.ReadFile("../../../sdk/vectors/storage-write-grant.json")
	if err != nil {
		t.Fatal(err)
	}
	var shared struct {
		Names []struct {
			Covered bool
			Name    string
		} `json:"names"`
	}
	if err := json.Unmarshal(blob, &shared); err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, c := range shared.Names {
		if !strings.Contains(c.Name, "/provider-key/") {
			continue
		}
		read++
		if StatementName(42, c.Name) != c.Covered {
			t.Errorf("%q: covered must be %v", c.Name, c.Covered)
		}
	}
	if read < 5 {
		t.Fatalf("only %d statement names in the vectors", read)
	}
}
