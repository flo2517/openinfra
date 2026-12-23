package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestRunMeshRefusesBadArguments(t *testing.T) {
	wallet := t.TempDir() + "/tenant.key"
	if err := os.WriteFile(wallet, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	const local, remote = "http://127.0.0.1:9944", "https://rpc.example.org"
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "usage"},
		{[]string{"create"}, "usage"},
		{[]string{"add", "--chain", local, "--network", "n", "--lease-id", "7"}, "--wallet"},
		{[]string{"add", "--chain", local, "--wallet", wallet, "--lease-id", "7"}, "--network"},
		{[]string{"status", "--chain", local, "--network", "n"}, "one of"},
		{[]string{"remove", "--chain", local, "--wallet", wallet, "--lease-id", "7", "--account", "00"}, "only read"},
		{[]string{"add", "--chain", local, "--wallet", wallet, "--lease-id", "7", "--tag", "00"}, "only read"},
		{[]string{"status", "--chain", local, "--wallet", wallet}, "--network and --tag"},
		// Another account's name means nothing: only its wallet derives the tag.
		{[]string{"status", "--chain", local, "--network", "n", "--account", "00"}, "needs --wallet"},
		{[]string{"status", "--chain", local, "--tag", "00", "--account", "00"}, "32 bytes"},
		{[]string{"add", "--chain", remote, "--wallet", wallet, "--network", "n", "--lease-id", "7"}, "not loopback"},
	} {
		if err := runMesh(c.args, io.Discard); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
}
