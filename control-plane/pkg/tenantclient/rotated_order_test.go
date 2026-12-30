package tenantclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/envelopesig"
	"github.com/openinfra/network/internal/hybridkem"
)

// rotatedChain plants a customer whose key was changed: the account's key in force is the new key, and the new key
// acts for the account. Each account's free balance is set apart, so a test can short either one.
func rotatedChain(oldAccount, newAccount [32]byte, accountFree, signingFree uint64) *fakeChain {
	chain := newFakeChain()
	chain.genesis = [32]byte{0xcc}
	chain.storage[blockchainbridge.OnChainSchedulingEnabledStorageKey()] = []byte{1}
	chain.storage[blockchainbridge.MapStorageKey("Keys", "IdentityOfKey", newAccount[:])] = oldAccount[:]
	chain.storage[blockchainbridge.MapStorageKey("Keys", "CurrentKey", oldAccount[:])] = newAccount[:]
	chain.storage[blockchainbridge.MapStorageKey("System", "Account", oldAccount[:])] = binary.LittleEndian.AppendUint64(make([]byte, 16), accountFree)
	chain.storage[blockchainbridge.MapStorageKey("System", "Account", newAccount[:])] = binary.LittleEndian.AppendUint64(make([]byte, 16), signingFree)
	return chain
}

// An order from a changed key is the customer's order: the lease names the account, the extrinsic acts for it, the
// PUT is signed by the key in force, and the envelope opens with the provider's key. Nothing in it names the old key
// as a signer.
func TestAFullOrderFromAChangedKeyOverFakeChainAndMailbox(t *testing.T) {
	ctx := context.Background()
	oldSeed := bytes.Repeat([]byte{0x11}, 32)
	newSeed := bytes.Repeat([]byte{0x22}, 32)
	oldAccount, _ := AccountFromSeed(oldSeed)
	newAccount, _ := AccountFromSeed(newSeed)
	chain := rotatedChain(oldAccount, newAccount, 10_000, 10_000)
	chainServer := httptest.NewServer(chain.handler())
	defer chainServer.Close()
	client, err := NewClient(chainServer.URL, newSeed, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}

	providerPublic, providerPrivate, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var provider [32]byte
	provider[0] = 0x98

	var mu sync.Mutex
	var puts []string
	var signatures []string
	mailbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		puts = append(puts, r.Method+" "+r.URL.Path+"|"+hex.EncodeToString(body))
		signatures = append(signatures, r.Header.Get(envelopesig.SignatureHeader))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer mailbox.Close()

	const workloadID = "e2e00000-0000-4000-8000-0000000000c1"
	salt := bytes.Repeat([]byte{0x6b}, SaltLen)
	spec := SpecInputs{WorkloadID: workloadID, Image: "docker.io/library/busybox:1.36", CPUCores: 0.5, MemoryMB: 128, Runtime: agentv1.Runtime_RUNTIME_CONTAINER}
	specBytes, err := BuildSpecBytes(spec, salt)
	if err != nil {
		t.Fatal(err)
	}
	specHash := mustSpecHash(t, specBytes)

	// The provider's key is on chain. The scheduling decision and the lease appear when the order is submitted, and
	// name the customer's account, the account the key in force was rotated in for.
	chain.mu.Lock()
	chain.storage[blockchainbridge.EncryptionKeysStorageKey(provider)] = providerPublic.Bytes()
	chain.onSubmit = func(f *fakeChain) {
		decision := make([]byte, 40)
		binary.LittleEndian.PutUint64(decision[:8], 4294967306)
		copy(decision[8:], oldAccount[:])
		f.storage[blockchainbridge.MapStorageKey("Scheduling", "ScheduledWorkloads", specHash[:])] = decision
		lease := make([]byte, 105)
		copy(lease[:32], provider[:])
		copy(lease[32:64], oldAccount[:])
		copy(lease[64:96], specHash[:])
		binary.LittleEndian.PutUint32(lease[96:100], 100)
		binary.LittleEndian.PutUint32(lease[100:104], 5100)
		lease[104] = 0
		f.storage[blockchainbridge.LeaseStorageKey(4294967306)] = lease
	}
	chain.mu.Unlock()

	result, err := Submit(ctx, client, SubmitOptions{
		Spec: spec, Salt: salt,
		Params:      ScheduleParams{Profile: 1, CPUMillicores: 500, RAMMB: 128, StorageGB: 1, DurationBlocks: 5000, DeliveryLocators: []string{mailbox.URL}},
		WaitTimeout: 5 * time.Second, PollInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("submit from a changed key: %v", err)
	}
	if result.LeaseID != 4294967306 || result.Provider != provider || !result.DeliveryComplete() {
		t.Fatalf("the order did not place and deliver: lease %d, complete %v", result.LeaseID, result.DeliveryComplete())
	}
	if client.Account() != oldAccount {
		t.Fatalf("the client acts for %x, want the customer's account %x", client.Account(), oldAccount)
	}

	// Exactly one extrinsic, wrapped so that it acts for the account.
	chain.mu.Lock()
	submitted := append([]string(nil), chain.submitted...)
	chain.mu.Unlock()
	if len(submitted) != 1 {
		t.Fatalf("submitted %d extrinsics, want 1", len(submitted))
	}
	wrapped := append([]byte{27, 0}, oldAccount[:]...)
	if !strings.Contains(submitted[0], hex.EncodeToString(wrapped)) {
		t.Fatal("the order's extrinsic does not act for the customer's account")
	}

	// The PUT is signed by the key in force (the new key), and only by it.
	mu.Lock()
	defer mu.Unlock()
	if len(puts) != 1 || !strings.HasPrefix(puts[0], "PUT /envelopes/4294967306|") {
		t.Fatalf("want one PUT for the lease, got %d", len(puts))
	}
	sent, err := hex.DecodeString(strings.TrimPrefix(puts[0], "PUT /envelopes/4294967306|"))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := hex.DecodeString(signatures[0])
	if err != nil {
		t.Fatalf("the signature header is not hex: %v", err)
	}
	if !envelopesig.Verify(chain.genesis, 4294967306, sent, newAccount, wire) {
		t.Fatal("the PUT must verify under the key in force")
	}
	if envelopesig.Verify(chain.genesis, 4294967306, sent, oldAccount, wire) {
		t.Fatal("the PUT must not verify under the replaced key")
	}
	plaintext, err := hybridkem.Open(providerPrivate, hybridkem.EnvelopeInfo(chain.genesis, 4294967306), sent)
	if err != nil {
		t.Fatalf("the envelope must open with the provider's key: %v", err)
	}
	if !bytes.Equal(plaintext, specBytes) {
		t.Fatal("the delivered plaintext must be the committed spec bytes")
	}
}

// After a rotation the signing key pays the fees, so an order is refused before anything is signed when either the
// account or the signing key is one unit short of what the order needs. Both are checked, and each names itself.
func TestAChangedKeyOrderNeedsBothBalancesBeforeSigning(t *testing.T) {
	oldSeed := bytes.Repeat([]byte{0x33}, 32)
	newSeed := bytes.Repeat([]byte{0x44}, 32)
	oldAccount, _ := AccountFromSeed(oldSeed)
	newAccount, _ := AccountFromSeed(newSeed)
	spec, salt := groupSpec("e2e00000-0000-4000-8000-0000000000c2"), make([]byte, SaltLen)
	need := RequiredOrderBalance(1)

	cases := map[string]struct {
		accountFree, signingFree uint64
		refusal                  string
	}{
		"both covered":      {need, need, ""},
		"signing key short": {need * 10, need - 1, "the signing key, which pays the fees"},
		"account short":     {need - 1, need * 10, "the free balance is"},
	}
	for name, c := range cases {
		chain := rotatedChain(oldAccount, newAccount, c.accountFree, c.signingFree)
		server := httptest.NewServer(chain.handler())
		client, err := NewClient(server.URL, newSeed, &http.Client{Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		_, err = Submit(context.Background(), client, SubmitOptions{Spec: spec, Salt: salt,
			Params: groupParams("https://mailbox.example:8081"), NoDeliver: true,
			WaitTimeout: 20 * time.Millisecond, PollInterval: 5 * time.Millisecond})
		server.Close()
		chain.mu.Lock()
		sent := len(chain.submitted)
		chain.mu.Unlock()
		if c.refusal == "" {
			if sent != 1 {
				t.Errorf("%s: a covered order was not sent (%v)", name, err)
			}
			continue
		}
		if sent != 0 || err == nil || !strings.Contains(err.Error(), c.refusal) {
			t.Errorf("%s: sent %d, err %v; want a refusal naming %q before signing", name, sent, err, c.refusal)
		}
	}
}

// The account a key acts for is read at the head the caller pins: the new key acts for the customer's account, and
// the replaced key acts for nothing, so a command that compares a lease's consumer with it refuses.
func TestAccountAtReadsTheKeyInForceAtThePinnedHead(t *testing.T) {
	oldSeed := bytes.Repeat([]byte{0x55}, 32)
	newSeed := bytes.Repeat([]byte{0x66}, 32)
	oldAccount, _ := AccountFromSeed(oldSeed)
	newAccount, _ := AccountFromSeed(newSeed)
	chain := rotatedChain(oldAccount, newAccount, 1, 1)
	server := httptest.NewServer(chain.handler())
	defer server.Close()
	ctx := context.Background()
	const head = "0x" + "07"

	newClient, err := NewClient(server.URL, newSeed, &http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if account, err := newClient.AccountAt(ctx, head); err != nil || account != oldAccount {
		t.Fatalf("the new key acts for %x (%v), want the customer's account %x", account, err, oldAccount)
	}
	oldClient, err := NewClient(server.URL, oldSeed, &http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oldClient.AccountAt(ctx, head); err == nil {
		t.Fatal("the replaced key must not act for the account")
	}
}
