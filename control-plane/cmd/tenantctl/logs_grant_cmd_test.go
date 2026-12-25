package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The limits are required and above zero: a grant is never unlimited.
func TestTheLogLimitsAreRequiredAboveZero(t *testing.T) {
	if err := logsGrantLimits(0, 10); err == nil {
		t.Fatal("a zero day limit passed")
	}
	if err := logsGrantLimits(10, 0); err == nil {
		t.Fatal("a zero total limit passed")
	}
	if err := logsGrantLimits(10, 100); err != nil {
		t.Fatalf("two limits above zero were refused: %v", err)
	}
}

// A copy that still holds a valid grant is not replaced without --renew; an expired one or no copy is fine.
func TestAValidCopyIsNotReplacedWithoutRenew(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "grant.json")
	if err := refuseOverValidCopy(path, 100, false); err != nil {
		t.Fatalf("no copy refused: %v", err)
	}
	blob, _ := json.Marshal(logGrantCopy{Lease: 7, Expiry: 500})
	if err := os.WriteFile(path, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := refuseOverValidCopy(path, 100, false); err == nil {
		t.Fatal("a valid copy was replaced without --renew")
	}
	if err := refuseOverValidCopy(path, 100, true); err != nil {
		t.Fatalf("--renew was refused: %v", err)
	}
	if err := refuseOverValidCopy(path, 600, false); err != nil {
		t.Fatalf("an expired copy was refused: %v", err)
	}
}

// A copy that is not valid JSON is an error, not a silent new grant.
func TestAnUnreadableCopyIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grant.json")
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := refuseOverValidCopy(path, 100, false); err == nil {
		t.Fatal("a broken copy passed")
	}
}
