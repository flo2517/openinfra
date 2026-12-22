package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestSnapshotCommandsRefuseBadInvocations(t *testing.T) {
	cases := [][]string{
		nil,
		{"bogus"},
		{"create"},
		{"verify", "--anchor", "x"},
		{"restore", "--dst", "x"},
		{"keygen"},
		{"run", "--volume", "v"},
		{"prune"},
		{"prune", "--keep-last", "0", "--key", "k", "--root", "r", "--vault", "v", "--chain", "c", "--index", "i", "--nodes", "n"},
	}
	for _, args := range cases {
		var out, errOut bytes.Buffer
		if err := runSnapshot(args, &out, &errOut); err == nil {
			t.Fatalf("snapshot %v: want an error", args)
		}
	}
}

func TestSnapshotKeygenPrintsTheShortIDOnly(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/snapshot.seed"
	var out, errOut bytes.Buffer
	if err := runSnapshot([]string{"keygen", "--out", path}, &out, &errOut); err != nil {
		t.Fatalf("keygen: %v (%s)", err, errOut.String())
	}
	id := strings.TrimSpace(out.String())
	if len(id) != 64 {
		t.Fatalf("keygen printed %q, want a 32-byte hex id", id)
	}
	var again bytes.Buffer
	if err := runSnapshot([]string{"keygen", "--out", path}, &again, &errOut); err == nil {
		t.Fatal("keygen must not overwrite an existing seed file")
	}
}
