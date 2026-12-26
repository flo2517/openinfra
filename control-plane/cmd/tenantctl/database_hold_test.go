package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDatabaseHoldNotice(t *testing.T) {
	command := removeRecordCommand("/db", "/w.key", "http://127.0.0.1:9944", 7)
	if command != "tenantctl database remove-record --dir /db --wallet /w.key --chain http://127.0.0.1:9944 --lease-id 7" {
		t.Fatalf("command: %s", command)
	}
	if got := databaseHoldNotice(true, nil, command); !strings.Contains(got, "still held") || !strings.Contains(got, command) {
		t.Fatalf("held: %s", got)
	}
	if got := databaseHoldNotice(false, nil, command); !strings.Contains(got, "no deposit is held") {
		t.Fatalf("not held: %s", got)
	}
	// A failed read must not read as "nothing is held".
	if got := databaseHoldNotice(false, errors.New("node down"), command); !strings.Contains(got, "could not say") || !strings.Contains(got, command) {
		t.Fatalf("failed read: %s", got)
	}
}

func TestTheRemoveRecordCommandWorksOnARemoteChain(t *testing.T) {
	if got := removeRecordCommand("/db", "/w.key", "https://rpc.example.org", 7); !strings.HasSuffix(got, " --trust-rpc") {
		t.Fatalf("remote chain: %s", got)
	}
}

func TestWithoutADirectoryTheDepositIsStillNamed(t *testing.T) {
	got := databaseDeposit(t.Context(), nil, "", "/w.key", "http://127.0.0.1:9944", 7)
	if !strings.Contains(got, "10 units") || !strings.Contains(got, "remove-record --dir <database-directory>") {
		t.Fatalf("general line: %s", got)
	}
}

// Another lease's directory is refused before the wallet is even opened, so nothing can be signed.
func TestStopAndAbandonRefuseAnotherLeasesDatabase(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "group_id"), []byte(strings.Repeat("g", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeDatabaseLease(dir, 7, [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := checkDatabaseDirOfLease(dir, 7); err != nil {
		t.Fatalf("its own lease: %v", err)
	}
	stop := runStop([]string{"--wallet", "/none", "--chain", "http://127.0.0.1:1", "--lease-id", "8", "--database-dir", dir})
	abandon := runLeaseAbandon(t.Context(), leaseAbandonRequest{wallet: "/none", chain: "http://127.0.0.1:1", lease: 8, databaseDir: dir}, nil, nil)
	for name, err := range map[string]error{"stop": stop, "abandon": abandon} {
		if err == nil || !strings.Contains(err.Error(), "database of lease 7, not 8") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
