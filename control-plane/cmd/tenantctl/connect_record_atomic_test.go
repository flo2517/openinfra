package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// The connected-leases record is replaced as a whole, never rewritten in place:
// a crash in an in-place write would drop the record of every lease in the folder.
func TestConfirmedUpdateReplacesTheLeaseRecordAtomically(t *testing.T) {
	dir, _ := databaseDirForTest(t)
	var out, errOut bytes.Buffer
	if err := runConnect([]string{"--dir", dir, "--address", "10.254.0.5"}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if err := recordConnectedLease(dir, 7, "10.254.0.2"); err != nil {
		t.Fatal(err)
	}
	line := "postgresql://tenant@db.example.net:5432/app?channel_binding=disable&hostaddr=10.254.0.5&sslmode=verify-full"
	var report bytes.Buffer
	if err := reportMovedContainers(movedReport{dir: dir, current: "10.254.0.5", line: line, version: 1, notAfter: 2}, &report); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, connectedLeasesFile)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	var confirm bytes.Buffer
	if err := confirmUpdate(dir, 7, &confirm); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Fatal("the lease record was rewritten in place")
	}
}
