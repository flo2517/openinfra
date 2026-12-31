package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/envelopesig"
	"github.com/openinfra/network/pkg/tenantclient"
)

// A group placed under the first key is the same group when it is run again, with the same ids, under the key that
// replaced it: nothing is signed or paid a second time, and the account's balance is the one shown.
func TestScheduleGroupAfterAKeyChangeIsTheSameGroup(t *testing.T) {
	chain := &groupChain{storage: map[string][]byte{}}
	server := httptest.NewServer(chain.handler(t))
	defer server.Close()
	dir := t.TempDir()
	firstWallet := writeWallet(t, dir, false)
	secondSeed := bytes.Repeat([]byte{8}, 32)
	secondWallet := filepath.Join(dir, "second.key")
	if err := os.WriteFile(secondWallet, secondSeed, 0o600); err != nil {
		t.Fatal(err)
	}
	account, _ := tenantclient.AccountFromSeed(bytes.Repeat([]byte{7}, 32))
	second, _ := tenantclient.AccountFromSeed(secondSeed)
	balance := make([]byte, 80)
	binary.LittleEndian.PutUint64(balance[16:24], 1_000_000)
	chain.storage[blockchainbridge.OnChainSchedulingEnabledStorageKey()] = []byte{1}
	chain.storage[blockchainbridge.MapStorageKey("System", "Account", account[:])] = balance

	caFile := groupMailboxCA(t)
	args := func(wallet, image string) []string {
		return []string{
			"--wallet", wallet, "--chain", server.URL, "--mailboxes", "https://mailbox.example:8081", "--mailbox-ca", caFile,
			"--image", "docker.io/library/busybox@sha256:" + strings.Repeat(image, 64),
			"--cpu-millicores", "500", "--ram-mb", "128", "--storage-gb", "1", "--duration-blocks", "5000",
			"--workload-ids", "e2e00000-0000-4000-8000-0000000000d1,e2e00000-0000-4000-8000-0000000000d2",
			"--replicas", "2", "--wait-secs", "1",
		}
	}
	submitted := func() int {
		chain.mu.Lock()
		defer chain.mu.Unlock()
		return chain.submitted
	}
	var out, errOut bytes.Buffer
	_ = runScheduleGroup(args(firstWallet, "a"), &out, &errOut) // placed; there is no lease to deliver to
	if submitted() != 1 {
		t.Fatalf("the group was not placed: %s %s", out.String(), errOut.String())
	}

	chain.mu.Lock()
	chain.storage[blockchainbridge.MapStorageKey("Keys", "IdentityOfKey", second[:])] = account[:]
	chain.storage[blockchainbridge.MapStorageKey("Keys", "CurrentKey", account[:])] = second[:]
	chain.mu.Unlock()
	out.Reset()
	err := runScheduleGroup(args(secondWallet, "a"), &out, &errOut)
	if submitted() != 1 || !strings.Contains(out.String(), "already placed") || !strings.Contains(out.String(), "free balance:  1000000") {
		t.Fatalf("the rerun under the new key: %d submitted, %v\n%s", submitted(), err, out.String())
	}

	// Another image under the same ids is not the same order: refused, nothing paid.
	err = runScheduleGroup(args(secondWallet, "b"), &out, &errOut)
	if submitted() != 1 || err == nil || !strings.Contains(err.Error(), "replica 0") {
		t.Fatalf("a changed group: %d submitted, %v", submitted(), err)
	}
}

// An envelope saved under the replaced key is the same envelope, signed again: the mailboxes refuse the old signature.
func TestASavedEnvelopeIsSignedAgainAfterAKeyChange(t *testing.T) {
	genesis := [32]byte{0xcc}
	first := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	second := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
	p := samplePending("https://mailbox.example")
	p.Signature = envelopesig.Sign(first, genesis, p.LeaseID, p.Envelope)
	saved := append([]byte(nil), p.Signature...)
	p.signUnderKeyInForce(genesis, first)
	if !bytes.Equal(p.Signature, saved) {
		t.Fatal("a signature under the key in force was replaced")
	}
	p.signUnderKeyInForce(genesis, second)
	if !envelopesig.Verify(genesis, p.LeaseID, p.Envelope, [32]byte(second.Public().(ed25519.PublicKey)), p.Signature) {
		t.Fatal("the envelope is not signed by the key in force")
	}
}
