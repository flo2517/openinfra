package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheRecordsProviderMustBeAnAccount(t *testing.T) {
	if _, err := providerAccount(strings.Repeat("ab", 32)); err != nil {
		t.Fatalf("64 hex digits are an account: %v", err)
	}
	if _, err := providerAccount("abcd"); err == nil {
		t.Fatal("a short provider is refused")
	}
}

func TestAForkRefusesTheLogsByName(t *testing.T) {
	var out bytes.Buffer
	forked := leaseContents{Names: []namedContents{{Name: "a.sealed", Versions: []version{{Digest: "1"}, {Digest: "2"}}}}}
	if err := refuseForks(&out, forked); err == nil || !strings.Contains(out.String(), "1 name(s) fork") {
		t.Fatalf("a fork is refused: %v, %s", err, out.String())
	}
	clean := leaseContents{Names: []namedContents{{Name: "a.sealed", Versions: []version{{Digest: "1"}}}}}
	if err := refuseForks(&out, clean); err != nil {
		t.Fatalf("one content is not a fork: %v", err)
	}
}

func TestOnlyOneContentPerSealedNameIsWritten(t *testing.T) {
	contents := leaseContents{Names: []namedContents{
		{Name: "observation/7/stdout/s/0001.sealed", Versions: []version{{Data: []byte("one")}}},
		{Name: "observation/7/stdout/s/0002.sealed", Versions: []version{{Data: []byte("x")}, {Data: []byte("y")}}},
		{Name: "observation/7/stdout/s/head-1.head", Versions: []version{{Data: []byte("h")}}},
	}}
	dir, err := writeSealedFolder(contents)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	entries, _ := os.ReadDir(dir)
	// The one-content batch is numbered; the head is written under its flat name for the batch reader's head checks.
	if len(entries) != 2 || entries[0].Name() != "000000.sealed" || entries[1].Name() != "observation_7_stdout_s_head-1.head" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("only the one-content sealed name is written: %v", names)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "000000.sealed"))
	if string(data) != "one" {
		t.Fatalf("the content written: %q", data)
	}
}
