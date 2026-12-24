package tenantclient

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/hybridkem"
)

func groupSpec(workloadID string) SpecInputs {
	return SpecInputs{
		WorkloadID: workloadID,
		Image:      "docker.io/library/busybox:1.36",
		CPUCores:   0.5,
		MemoryMB:   128,
		Runtime:    agentv1.Runtime_RUNTIME_CONTAINER,
	}
}

func groupParams(locator string) ScheduleParams {
	return ScheduleParams{
		Profile:          1,
		CPUMillicores:    500,
		RAMMB:            128,
		StorageGB:        1,
		DurationBlocks:   5000,
		DeliveryLocators: []string{locator},
	}
}

func TestGroupCommitmentIsOrderSensitiveAndDomainSeparated(t *testing.T) {
	a, b := [32]byte{1}, [32]byte{2}
	if GroupCommitment([][32]byte{a, b}) == GroupCommitment([][32]byte{b, a}) {
		t.Fatal("the commitment must depend on the replica order")
	}
	if GroupCommitment([][32]byte{a}) == a {
		t.Fatal("a group of one is not its spec hash: the domain tag separates them")
	}
	if GroupCommitment([][32]byte{a}) != GroupCommitment([][32]byte{a}) {
		t.Fatal("the commitment must be deterministic")
	}
}

func TestSubmitGroupRefusesABadReplicaCountBeforeAnyRPC(t *testing.T) {
	ctx := context.Background()
	if _, err := SubmitGroup(ctx, nil, GroupSubmitOptions{}); !errors.Is(err, ErrGroupReplicas) {
		t.Fatalf("zero replicas: got %v", err)
	}
	nine := make([]SpecInputs, blockchainbridge.MaxReplicasPerGroup+1)
	if _, err := SubmitGroup(ctx, nil, GroupSubmitOptions{Replicas: nine}); !errors.Is(err, ErrGroupReplicas) {
		t.Fatalf("nine replicas: got %v", err)
	}
}

func TestSubmitGroupRefusesAChainWithoutTheCallAndSubmitsNothing(t *testing.T) {
	ctx := context.Background()
	chain := newFakeChain()
	chain.specVersion = MinGroupSpecVersion - 1
	server := httptest.NewServer(chain.handler())
	defer server.Close()
	var seed [32]byte
	for i := range seed {
		seed[i] = 0x42
	}
	client, err := NewClient(server.URL, seed[:], http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	_, err = SubmitGroup(ctx, client, GroupSubmitOptions{
		Replicas: []SpecInputs{groupSpec("e2e00000-0000-4000-8000-0000000000a1")},
		Salts:    [][]byte{make([]byte, SaltLen)},
		Params:   groupParams("https://mailbox.example:8081"),
	})
	if !errors.Is(err, ErrGroupCallUnavailable) {
		t.Fatalf("a chain without the call must be refused clearly: %v", err)
	}
	chain.mu.Lock()
	defer chain.mu.Unlock()
	if len(chain.submitted) != 0 {
		t.Fatalf("nothing may be submitted to a chain without the call: %v", chain.submitted)
	}
}

// A group of one replica, end to end over the fake chain: the call is signed and
// submitted, the finalized group record names the replica, the lease matches the
// spec, and the sealed envelope reaches the mailbox.
func TestSubmitGroupOfOneReplicaDeliversItsSpec(t *testing.T) {
	ctx := context.Background()
	chain := newFakeChain()
	for i := range chain.genesis {
		chain.genesis[i] = 0xcc
	}
	server := httptest.NewServer(chain.handler())
	defer server.Close()
	var seed [32]byte
	for i := range seed {
		seed[i] = 0x42
	}
	client, err := NewClient(server.URL, seed[:], http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	providerPublic, _, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var provider [32]byte
	provider[0] = 0x99

	var mu sync.Mutex
	var mailboxHits []string
	mailbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		mailboxHits = append(mailboxHits, r.Method+" "+r.URL.Path+"|"+hex.EncodeToString(body[:8]))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer mailbox.Close()

	salt := make([]byte, SaltLen)
	for i := range salt {
		salt[i] = 0x6b
	}
	spec := groupSpec("e2e00000-0000-4000-8000-0000000000a2")
	specBytes, err := BuildSpecBytes(spec, salt)
	if err != nil {
		t.Fatal(err)
	}
	specHash := mustSpecHash(t, specBytes)
	commitment := GroupCommitment([][32]byte{specHash})
	account := client.Account()

	// The chain state the group call would leave behind: the provider's key, the
	// finalized group record (request hash, one replica hash, one lease), and the lease.
	const leaseID = uint64(4294967401)
	chain.mu.Lock()
	chain.storage[blockchainbridge.OnChainSchedulingEnabledStorageKey()] = []byte{1}
	chain.storage[blockchainbridge.EncryptionKeysStorageKey(provider)] = providerPublic.Bytes()
	record := make([]byte, 0, 32+1+32+1+8)
	record = append(record, make([]byte, 32)...) // request hash (not checked here)
	record = append(record, 0x04)                // compact(1)
	record = append(record, specHash[:]...)
	record = append(record, 0x04) // compact(1)
	var lid [8]byte
	binary.LittleEndian.PutUint64(lid[:], leaseID)
	record = append(record, lid[:]...)
	chain.storage[blockchainbridge.ScheduledGroupStorageKey(account, commitment)] = record
	lease := make([]byte, 105)
	copy(lease[:32], provider[:])
	copy(lease[32:64], account[:])
	copy(lease[64:96], specHash[:])
	binary.LittleEndian.PutUint32(lease[96:100], 100)
	binary.LittleEndian.PutUint32(lease[100:104], 5100)
	lease[104] = 0
	chain.storage[blockchainbridge.LeaseStorageKey(leaseID)] = lease
	chain.mu.Unlock()

	result, err := SubmitGroup(ctx, client, GroupSubmitOptions{
		Replicas:     []SpecInputs{spec},
		Salts:        [][]byte{salt},
		Params:       groupParams(mailbox.URL),
		WaitTimeout:  5 * time.Second,
		PollInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("submit group: %v", err)
	}
	if result.Commitment != commitment {
		t.Fatal("the commitment must be the one the record is keyed by")
	}
	if len(result.Replicas) != 1 || result.Replicas[0].LeaseID != leaseID {
		t.Fatalf("replicas: %+v", result.Replicas)
	}
	if !result.DeliveryComplete() {
		t.Fatalf("delivery incomplete: %+v", result.Replicas[0].Locators)
	}
	chain.mu.Lock()
	submitted := len(chain.submitted)
	chain.mu.Unlock()
	if submitted != 1 {
		t.Fatalf("one call must be submitted, got %d", submitted)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(mailboxHits) != 1 || !strings.HasPrefix(mailboxHits[0], "PUT /envelopes/") {
		t.Fatalf("the sealed envelope must reach the mailbox once: %v", mailboxHits)
	}
}

func TestGroupDepositFollowsThePalletFormula(t *testing.T) {
	// One locator: the delivery argument is 1 + 128 = 129 bytes, two steps of 100,
	// so 10 + 2. Two locators: 1 + 256 = 257 bytes, three steps, so 10 + 3.
	if got := GroupDepositPerReplica(1); got != 12 {
		t.Fatalf("one locator: deposit %d, want 12", got)
	}
	if got := GroupDepositPerReplica(2); got != 13 {
		t.Fatalf("two locators: deposit %d, want 13", got)
	}
}

func TestSubmitGroupRefusesAChainWithSchedulingSwitchedOff(t *testing.T) {
	ctx := context.Background()
	chain := newFakeChain()
	server := httptest.NewServer(chain.handler())
	defer server.Close()
	var seed [32]byte
	for i := range seed {
		seed[i] = 0x42
	}
	client, err := NewClient(server.URL, seed[:], http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	salt := make([]byte, SaltLen)
	_, err = SubmitGroup(ctx, client, GroupSubmitOptions{
		Replicas: []SpecInputs{groupSpec("e2e00000-0000-4000-8000-0000000000a3")},
		Salts:    [][]byte{salt},
		Params:   groupParams("https://mailbox.example:8081"),
	})
	if !errors.Is(err, ErrGroupSchedulingDisabled) {
		t.Fatalf("a chain with scheduling off must be refused before signing: %v", err)
	}
	chain.mu.Lock()
	defer chain.mu.Unlock()
	if len(chain.submitted) != 0 {
		t.Fatalf("nothing may be submitted while scheduling is off: %v", chain.submitted)
	}
}

// The commitment's test vectors, computed independently with SHA-256 over the
// domain tag ("openinfra-replica-group-v1" and one NUL byte, 27 bytes), a one-byte
// replica count, and each 32-byte spec hash in replica order.
func TestGroupCommitmentMatchesTheIndependentVectors(t *testing.T) {
	a := [32]byte{}
	b := [32]byte{}
	for i := range a {
		a[i] = 0x11
		b[i] = 0x22
	}
	cases := []struct {
		name   string
		hashes [][32]byte
		want   string
	}{
		{"one replica", [][32]byte{a}, "939b524fa2dacf3cdfdde05624c854973febec7010bc54d47e562778aca67c89"},
		{"two replicas", [][32]byte{a, b}, "9ebb5e8869187db34ee6b00ca557c531ec4bc24513d4303418316e4229573110"},
		{"two replicas, swapped", [][32]byte{b, a}, "7928b47ad6cf979469ac4f81cdcfacb8749062b2029c17e19d3b1892733a23fa"},
	}
	for _, c := range cases {
		got := GroupCommitment(c.hashes)
		if hex.EncodeToString(got[:]) != c.want {
			t.Fatalf("%s: got %x, want %s", c.name, got, c.want)
		}
	}
}

// A submitted group that the chain refuses writes no record. The client must
// say so by the pallet's error name, not report a bare timeout.
func TestSubmitGroupNamesThePalletErrorWhenTheChainRefusesIt(t *testing.T) {
	ctx := context.Background()
	chain := newFakeChain()
	chain.storage[blockchainbridge.OnChainSchedulingEnabledStorageKey()] = []byte{1}
	server := httptest.NewServer(chain.handler())
	defer server.Close()
	var seed [32]byte
	for i := range seed {
		seed[i] = 0x43
	}
	client, err := NewClient(server.URL, seed[:], http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	var asked [32]byte
	client.extrinsicOutcome = func(_ context.Context, hash [32]byte, since uint64) (string, error) {
		asked = hash
		return "included in block 101 and failed: Scheduling.InsufficientDistinctProviders", nil
	}
	salt := make([]byte, SaltLen)
	_, err = SubmitGroup(ctx, client, GroupSubmitOptions{
		Replicas:     []SpecInputs{groupSpec("e2e00000-0000-4000-8000-0000000000a3")},
		Salts:        [][]byte{salt},
		Params:       groupParams("https://mailbox.example:8081"),
		WaitTimeout:  50 * time.Millisecond,
		PollInterval: 5 * time.Millisecond,
	})
	if err == nil {
		t.Fatal("a refused group must be an error")
	}
	if !strings.Contains(err.Error(), "Scheduling.InsufficientDistinctProviders") {
		t.Fatalf("the error must name the pallet error: %v", err)
	}
	if !strings.Contains(err.Error(), "the extrinsic was included in block 101 and failed") {
		t.Fatalf("the error must say the extrinsic failed on chain: %v", err)
	}
	if asked == ([32]byte{}) {
		t.Fatal("the outcome lookup must receive the submitted extrinsic's hash")
	}
	chain.mu.Lock()
	submitted := len(chain.submitted)
	chain.mu.Unlock()
	if submitted != 1 {
		t.Fatalf("exactly one extrinsic must be submitted, got %d", submitted)
	}
	if strings.Contains(err.Error(), "wait for the group record") {
		t.Fatalf("a named refusal must not be reported as a wait: %v", err)
	}
}
