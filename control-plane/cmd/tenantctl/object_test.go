package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/tenantsecrets"
)

func TestObjectCommandsRefuseBadInvocations(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"copy"},
		{"ls"},
		{"put", "--index", "i"},
		{"ls", "--index", "i", "extra"},
	} {
		if err := runObject(args, io.Discard, io.Discard); err == nil {
			t.Errorf("%q accepted", args)
		}
	}
}

func TestObjectRefusesARemoteChainEndpointByDefault(t *testing.T) {
	key := filepath.Join(t.TempDir(), "storage.key")
	if err := os.WriteFile(key, bytes.Repeat([]byte{1}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	err := runObject([]string{"audit", "--index", "i", "--key", key, "--chain", "http://chain.example:9944", "--name", "n"},
		io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--trust-rpc") {
		t.Fatalf("got %v", err)
	}
}

func TestObjectKeyPrintsThePublicHalfOnly(t *testing.T) {
	seed := bytes.Repeat([]byte{1}, 32)
	key := filepath.Join(t.TempDir(), "storage.key")
	if err := os.WriteFile(key, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runObject([]string{"key", "--key", key}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	public := strings.TrimSpace(out.String())
	if len(public) != 64 || public == hex.EncodeToString(seed) {
		t.Fatalf("printed %q", public)
	}
}

func TestObjectLsOfANewIndexIsEmpty(t *testing.T) {
	var out bytes.Buffer
	if err := runObject([]string{"ls", "--index", filepath.Join(t.TempDir(), "i")}, &out, io.Discard); err != nil || out.Len() != 0 {
		t.Fatalf("%q, %v", out.String(), err)
	}
}

func TestObjectLsSaysWhenTheIndexIsNotVerified(t *testing.T) {
	dir := t.TempDir()
	root, err := tenantsecrets.GenerateRoot()
	if err != nil {
		t.Fatal(err)
	}
	rootFile := filepath.Join(dir, "root")
	if err := root.Save(rootFile); err != nil {
		t.Fatal(err)
	}
	index := filepath.Join(dir, "index")

	var out, warnings bytes.Buffer
	if err := runObject([]string{"ls", "--index", index}, &out, &warnings); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warnings.String(), "not verified") || out.Len() != 0 {
		t.Fatalf("without --root: stdout %q, stderr %q", out.String(), warnings.String())
	}
	warnings.Reset()
	if err := runObject([]string{"ls", "--index", index, "--root", rootFile}, &out, &warnings); err != nil {
		t.Fatal(err)
	}
	if warnings.Len() != 0 {
		t.Fatalf("with --root: stderr %q", warnings.String())
	}
}

func TestRepairTakesOneObjectOrAll(t *testing.T) {
	base := []string{"repair", "--index", "i", "--root", "r", "--key", "k", "--chain", "c", "--nodes", "n"}
	for _, extra := range [][]string{
		{},
		{"--all", "--name", "a"},
		{"--name", "a", "--every", "1h"},
		{"--name", "a", "--bucket", "b"},
		{"--all", "--every", "1s"},
		{"--all", "--grace", "1h"},
		{"--all", "--every", "1h", "--grace", "-1h"},
		{"--all", "--bucket", "b"},
		{"--all", "--wallet", "w"},
	} {
		err := runObject(append(append([]string{}, base...), extra...), io.Discard, io.Discard)
		// None of them gets as far as reading the files, which do not exist.
		if err == nil || errors.Is(err, os.ErrNotExist) {
			t.Errorf("%q: %v", extra, err)
		}
	}
}

func TestObjectMailboxFlagsGoWhereAddressesAreFollowed(t *testing.T) {
	common := []string{"--index", "i", "--root", "r", "--key", "k", "--chain", "c"}
	for _, args := range [][]string{
		{"nodes", "--key", "k", "--chain", "c"},
		{"get", "--name", "a", "--out", "o", "--mailboxes", "https://m.example"},
		{"repair", "--name", "a", "--nodes", "n", "--mailbox-ca", "ca.pem"},
	} {
		if args[0] != "nodes" {
			args = append(args, common...)
		}
		err := runObject(args, io.Discard, io.Discard)
		if err == nil || errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "--mailbox") {
			t.Errorf("%q: %v", args, err)
		}
	}
	for _, c := range []struct{ mailboxes, ca, want string }{
		{"http://127.0.0.1:1", "", "--allow-http-mailboxes"},
		{"https://m.example", "", "--mailbox-ca is required"},
		{"https://a.example,https://b.example,https://c.example", "x,y", "--mailbox-ca names 2 files"},
	} {
		_, err := tenantMailboxes(objectFlags{mailboxes: c.mailboxes, mailboxCA: c.ca})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v", c, err)
		}
	}
}
