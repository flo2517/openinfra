package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A submit records each customer lease with the address its string carries.
func TestSubmitRecordsCustomerLeases(t *testing.T) {
	dir := t.TempDir()
	if err := recordConnectedLease(dir, 7, "10.254.0.2"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, connectedLeasesFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "7 10.254.0.2\n" {
		t.Fatalf("the record is %q", string(data))
	}
}

// After a move to a new address, a customer lease that holds the old string is named, with the new string
// written to a file for the update command. A lease that holds the current string is not named.
func TestMovedContainersAreNamedWithTheUpdate(t *testing.T) {
	dir := t.TempDir()
	if err := recordConnectedLease(dir, 7, "10.254.0.2"); err != nil {
		t.Fatal(err)
	}
	if err := recordConnectedLease(dir, 8, "10.254.0.5"); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	const line = "postgresql://tenant@x.pgdb.openinfra.internal:5432/app?hostaddr=10.254.0.5"
	r := movedReport{dir: dir, current: "10.254.0.5", line: line, version: 1700000000, notAfter: 500, chainURL: "http://chain"}
	if err := reportMovedContainers(r, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, "lease 7") || strings.Contains(text, "lease 8") {
		t.Fatalf("the moved containers are wrong: %s", text)
	}
	if !strings.Contains(text, "--version 1700000000 --not-after 500") || !strings.Contains(text, "--chain http://chain") {
		t.Fatalf("the version, deadline or chain is still a placeholder: %s", text)
	}
	if !strings.Contains(text, "secret-update") || !strings.Contains(text, "--secret-name db-connection") {
		t.Fatalf("no update command: %s", text)
	}
	value, err := os.ReadFile(filepath.Join(dir, "connection-7.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(value), "hostaddr=10.254.0.5") {
		t.Fatalf("the value file holds the old string: %s", value)
	}
}
