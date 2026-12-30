package main

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/tenantdbkeys"
	"github.com/openinfra/network/pkg/tenantclient"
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

// The answer is for the account, also when its key was rotated: the wallet then holds a key that is not the account.
func TestRecordHeldReadsTheAccountsRecord(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 32)
	wallet := filepath.Join(t.TempDir(), "w.key")
	if err := os.WriteFile(wallet, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	var key, genesis, group [32]byte
	copy(key[:], ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	copy(genesis[:], bytes.Repeat([]byte{0xcc}, 32))
	copy(group[:], strings.Repeat("g", 32))
	account := [32]byte{1}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "group_id"), group[:], 0o600); err != nil {
		t.Fatal(err)
	}
	resource := tenantdbkeys.DatabaseResourceID(genesis, group)
	record := func(owner [32]byte) string {
		return blockchainbridge.DoubleMapStorageKey(tenantclient.EpochPalletName, tenantclient.EpochStorageItem, owner[:], resource[:])
	}
	rotated := map[string][]byte{
		blockchainbridge.MapStorageKey("Keys", "IdentityOfKey", key[:]):  account[:],
		blockchainbridge.MapStorageKey("Keys", "CurrentKey", account[:]): key[:],
		record(account): make([]byte, 76),
	}
	for name, c := range map[string]struct {
		storage map[string][]byte
		want    string
	}{
		"held":                       {map[string][]byte{record(key): make([]byte, 76)}, "record held: true\n"},
		"removed":                    {map[string][]byte{}, "record held: false\n"},
		"held, after a key rotation": {rotated, "record held: true\n"},
	} {
		server := httptest.NewServer((&groupChain{storage: c.storage}).handler(t))
		var out, errOut bytes.Buffer
		err := runDatabase([]string{"record-held", "--dir", dir, "--wallet", wallet, "--chain", server.URL}, &out, &errOut)
		server.Close()
		if err != nil || out.String() != c.want {
			t.Fatalf("%s: %q %v (%s)", name, out.String(), err, errOut.String())
		}
	}
	var out bytes.Buffer
	err := runDatabase([]string{"record-held", "--dir", dir, "--wallet", wallet, "--chain", "https://rpc.example.org"}, &out, &out)
	if err == nil || !strings.Contains(err.Error(), "not loopback") {
		t.Fatalf("a remote chain without --trust-rpc: %v", err)
	}
}
