package main

import (
	"bytes"
	"path/filepath"
	"strings"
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

// Status without --account finds the saved names under any spelling, and prints the account alone.
func TestOwnStatusFindsTheStateUnderEverySpellingOfTheGenesis(t *testing.T) {
	dir := t.TempDir()
	acc := strings.Repeat("cd", 32)
	st := &ownState{Genesis: "abcdef", Account: acc, Names: map[string]*ownName{"www.example.org": {}}}
	if err := saveOwnState(ownStatePath(dir, "abcdef", acc), st); err != nil {
		t.Fatal(err)
	}
	for _, spelling := range []string{"abcdef", "0xabcdef", "0xABCDEF"} {
		var out bytes.Buffer
		if err := runOwnStatus([]string{"--genesis", spelling, "--state-dir", dir, "--dns", "127.0.0.1:1"}, &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "www.example.org (account "+acc+")") {
			t.Fatalf("status under %q shows %q", spelling, out.String())
		}
	}
}
