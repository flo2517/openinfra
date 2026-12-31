package main

import (
	"path/filepath"
	"testing"
)

// The same genesis spelled with and without 0x, in either case, names the same
// own-domain state file: a name declared one way is found the other way.
func TestOwnStatePathIsTheSameForEverySpellingOfTheGenesis(t *testing.T) {
	dir := t.TempDir()
	want := ownStatePath(dir, "abcdef", "acc")
	for _, spelling := range []string{"0xabcdef", "0xABCDEF", "ABCDEF", " 0xabcdef "} {
		if got := ownStatePath(dir, spelling, "acc"); got != want {
			t.Fatalf("spelling %q names %s, want %s", spelling, filepath.Base(got), filepath.Base(want))
		}
	}
}
