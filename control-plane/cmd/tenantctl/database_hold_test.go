package main

import (
	"strings"
	"testing"
)

// The deposit notice names the exact command that returns the deposit, and prints nothing when no record is held.
func TestDatabaseHoldNotice(t *testing.T) {
	if got := databaseHoldNotice(false, "d", "w", "c", 7); got != "" {
		t.Fatalf("no record held must print nothing, got %q", got)
	}
	got := databaseHoldNotice(true, "/db", "/w.key", "http://rpc", 7)
	for _, want := range []string{"still held", "database remove-record", "--dir /db", "--wallet /w.key", "--chain http://rpc", "--lease-id 7"} {
		if !strings.Contains(got, want) {
			t.Fatalf("notice lacks %q: %s", want, got)
		}
	}
}
