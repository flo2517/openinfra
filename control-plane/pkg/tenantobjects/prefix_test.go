package tenantobjects

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// GetPrefix fetches the objects of one prefix, with their plaintext, and leaves
// the others alone.
func TestGetPrefixFetchesOnlyThePrefixWithTheirPlaintext(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	mine := map[string][]byte{
		"observation/42/stdout/00000000000000000000.sealed": pattern(LeafSize + 10),
		"observation/42/stdout/00000000000000000003.sealed": pattern(50),
	}
	for name, body := range mine {
		if _, err := f.store.Put(ctx, name, bytes.NewReader(body), f.addresses(), false); err != nil {
			t.Fatalf("put %s: %v", name, err)
		}
	}
	if _, err := f.store.Put(ctx, "reports/other.txt", bytes.NewReader([]byte("other")), f.addresses(), false); err != nil {
		t.Fatalf("put other: %v", err)
	}

	dir := t.TempDir()
	names, err := f.store.GetPrefix(ctx, "observation/42/stdout/", dir)
	if err != nil {
		t.Fatalf("get prefix: %v", err)
	}
	if len(names) != 2 {
		t.Fatalf("fetched %d objects, want 2: %v", len(names), names)
	}
	files, _ := os.ReadDir(dir)
	if len(files) != 2 {
		t.Fatalf("wrote %d files, want 2", len(files))
	}
	for _, name := range names {
		got, err := os.ReadFile(filepath.Join(dir, strings.ReplaceAll(name, "/", "_")))
		if err != nil || !bytes.Equal(got, mine[name]) {
			t.Fatalf("%s: plaintext differs (%v)", name, err)
		}
	}
}
