package tenantlogs

import (
	"strings"
	"testing"
)

// Reader before writer: the reader accepts a provider key statement leaf under the lease's folder, so a
// listing that holds one is not refused as an unknown name.
func TestTheReaderAcceptsAStatementLeaf(t *testing.T) {
	name := "observation/42/provider-key/00000000000000000007-" + strings.Repeat("ab", 32) + ".statement"
	if err := ValidName(name, 42); err != nil {
		t.Fatalf("a statement leaf must be a name the reader may fetch: %v", err)
	}
}
