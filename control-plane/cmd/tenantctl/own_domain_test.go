package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNextRevisionIsTheLargerOfNowAndLastPlusOne(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	if got := nextRevision(0, now); got != 1_800_000_000 {
		t.Fatalf("fresh revision = %d, want the current time", got)
	}
	if got := nextRevision(1_800_000_000, now); got != 1_800_000_001 {
		t.Fatalf("same-second revision = %d, want last+1", got)
	}
	if got := nextRevision(1_900_000_000, now); got != 1_900_000_001 {
		t.Fatalf("future stored revision = %d, want last+1", got)
	}
}

func TestOwnStateRoundTripIsMode0600AndAtomic(t *testing.T) {
	dir := t.TempDir()
	path := ownStatePath(dir, "aa", "bb")
	st, err := loadOwnState(path, "aa", "bb")
	if err != nil {
		t.Fatal(err)
	}
	st.Names["example.org"] = &ownName{Salt: strings.Repeat("01", 32), Leases: map[string]*ownEntry{
		"7": {Lease: 7, Port: 8080, Revision: 5, H: strings.Repeat("ab", 32)},
	}}
	if err := saveOwnState(path, st); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state mode = %o, want 0600", info.Mode().Perm())
	}
	back, err := loadOwnState(path, "aa", "bb")
	if err != nil {
		t.Fatal(err)
	}
	if back.Names["example.org"].Leases["7"].Revision != 5 {
		t.Fatalf("revision lost in the round trip")
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".own-*.tmp"))
	if len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
}

func TestTXTStringIsTheExactAdrFormat(t *testing.T) {
	var h [32]byte
	h[0] = 0xab
	s := txtOf(h)
	if !strings.HasPrefix(s, "v=oi4 h=ab") || len(s) != len("v=oi4 h=")+64 {
		t.Fatalf("TXT string = %q", s)
	}
	if strings.ToLower(s) != s {
		t.Fatalf("TXT string must be lowercase hex: %q", s)
	}
}

func TestLoadOwnStateRefusesAnUnreadableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOwnState(path, "aa", "bb"); err == nil {
		t.Fatal("an unreadable state file must be an error, not an empty state")
	}
}
