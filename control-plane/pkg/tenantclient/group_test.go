package tenantclient

import (
	"bytes"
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
	// The chain records the placed request: its hash is taken from the call it
	// received, so the record names this request and no other.
	chain.onSubmit = func(f *fakeChain) {
		call := callOfSubmitted(f.submitted[len(f.submitted)-1])
		requestHash := blockchainbridge.ReplicaGroupRequestHash(call)
		record := make([]byte, 0, 32+32+1+32+1+8)
		record = append(record, requestHash[:]...)
		record = append(record, 0x04) // compact(1)
		record = append(record, specHash[:]...)
		record = append(record, 0x04) // compact(1)
		var lid [8]byte
		binary.LittleEndian.PutUint64(lid[:], leaseID)
		record = append(record, lid[:]...)
		f.storage[blockchainbridge.ScheduledGroupStorageKey(account, commitment)] = record
	}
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

// callOfSubmitted returns the call inside a signed extrinsic built by
// BuildSignedExtrinsic: compact length, version, address, signature, then the
// mortal era, the compact nonce and the compact tip, then the call.
func callOfSubmitted(hexExtrinsic string) []byte {
	raw, _ := hex.DecodeString(strings.TrimPrefix(hexExtrinsic, "0x"))
	body := raw[compactWidth(raw):]
	pos := 1 + 1 + 32 + 1 + 64 // version, address tag, account, signature tag, signature
	pos += 2                   // mortal era
	pos += compactWidth(body[pos:])
	pos += compactWidth(body[pos:])
	return body[pos:]
}

func compactWidth(b []byte) int {
	switch b[0] & 3 {
	case 0:
		return 1
	case 1:
		return 2
	case 2:
		return 4
	default:
		return 1 + int(b[0]>>2) + 4
	}
}

// A record placed with other terms under the same commitment must refuse this
// request, not be reported as its success (the client's record check).
func TestSubmitGroupRefusesARecordPlacedWithOtherTerms(t *testing.T) {
	ctx := context.Background()
	chain := newFakeChain()
	server := httptest.NewServer(chain.handler())
	defer server.Close()
	var seed [32]byte
	for i := range seed {
		seed[i] = 0x44
	}
	client, err := NewClient(server.URL, seed[:], http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	salt := make([]byte, SaltLen)
	spec := groupSpec("e2e00000-0000-4000-8000-0000000000a4")
	specBytes, err := BuildSpecBytes(spec, salt)
	if err != nil {
		t.Fatal(err)
	}
	specHash := mustSpecHash(t, specBytes)
	commitment := GroupCommitment([][32]byte{specHash})
	record := make([]byte, 0, 32+1+32+1+8) // a request hash that is not this request's
	record = append(record, make([]byte, 32)...)
	record = append(record, 0x04)
	record = append(record, specHash[:]...)
	record = append(record, 0x04)
	record = append(record, make([]byte, 8)...)
	chain.mu.Lock()
	chain.storage[blockchainbridge.OnChainSchedulingEnabledStorageKey()] = []byte{1}
	chain.storage[blockchainbridge.ScheduledGroupStorageKey(client.Account(), commitment)] = record
	chain.mu.Unlock()
	_, err = SubmitGroup(ctx, client, GroupSubmitOptions{
		Replicas:     []SpecInputs{spec},
		Salts:        [][]byte{salt},
		Params:       groupParams("https://mailbox.example:8081"),
		WaitTimeout:  time.Second,
		PollInterval: 5 * time.Millisecond,
	})
	if !errors.Is(err, ErrGroupOtherTerms) {
		t.Fatalf("a record with other terms must be refused: %v", err)
	}
}

// One replica with a bad encryption key must not stop the others: every
// replica is attempted, the failure is reported, and the good replica's
// envelope still reaches the mailbox.
func TestSubmitGroupDeliversToEveryReplicaWhenOneFails(t *testing.T) {
	ctx := context.Background()
	chain := newFakeChain()
	server := httptest.NewServer(chain.handler())
	defer server.Close()
	var seed [32]byte
	for i := range seed {
		seed[i] = 0x45
	}
	client, err := NewClient(server.URL, seed[:], http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	goodPublic, _, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	badProvider, goodProvider := [32]byte{0x91}, [32]byte{0x92}

	var mu sync.Mutex
	var hits []string
	mailbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer mailbox.Close()

	salts := [][]byte{make([]byte, SaltLen), make([]byte, SaltLen)}
	salts[1][0] = 1
	specs := []SpecInputs{
		groupSpec("e2e00000-0000-4000-8000-0000000000b1"),
		groupSpec("e2e00000-0000-4000-8000-0000000000b2"),
	}
	var specHashes [][32]byte
	for i := range specs {
		specBytes, err := BuildSpecBytes(specs[i], salts[i])
		if err != nil {
			t.Fatal(err)
		}
		specHashes = append(specHashes, mustSpecHash(t, specBytes))
	}
	commitment := GroupCommitment(specHashes)
	account := client.Account()
	leaseIDs := []uint64{4294967501, 4294967502}
	providers := [][32]byte{badProvider, goodProvider}

	chain.mu.Lock()
	chain.storage[blockchainbridge.OnChainSchedulingEnabledStorageKey()] = []byte{1}
	chain.storage[blockchainbridge.EncryptionKeysStorageKey(badProvider)] = bytes.Repeat([]byte{0xff}, 32)
	chain.storage[blockchainbridge.EncryptionKeysStorageKey(goodProvider)] = goodPublic.Bytes()
	for i := range specs {
		lease := make([]byte, 105)
		copy(lease[:32], providers[i][:])
		copy(lease[32:64], account[:])
		copy(lease[64:96], specHashes[i][:])
		binary.LittleEndian.PutUint32(lease[96:100], 100)
		binary.LittleEndian.PutUint32(lease[100:104], 5100)
		chain.storage[blockchainbridge.LeaseStorageKey(leaseIDs[i])] = lease
	}
	chain.onSubmit = func(f *fakeChain) {
		call := callOfSubmitted(f.submitted[len(f.submitted)-1])
		requestHash := blockchainbridge.ReplicaGroupRequestHash(call)
		record := append([]byte{}, requestHash[:]...)
		record = append(record, 0x08) // compact(2)
		for _, h := range specHashes {
			record = append(record, h[:]...)
		}
		record = append(record, 0x08) // compact(2)
		for _, id := range leaseIDs {
			var lid [8]byte
			binary.LittleEndian.PutUint64(lid[:], id)
			record = append(record, lid[:]...)
		}
		f.storage[blockchainbridge.ScheduledGroupStorageKey(account, commitment)] = record
	}
	chain.mu.Unlock()

	result, err := SubmitGroup(ctx, client, GroupSubmitOptions{
		Replicas:     specs,
		Salts:        salts,
		Params:       groupParams(mailbox.URL),
		WaitTimeout:  5 * time.Second,
		PollInterval: 10 * time.Millisecond,
	})
	if err == nil || !strings.Contains(err.Error(), "replica 0") {
		t.Fatalf("the failing replica must be reported as replica 0: %v", err)
	}
	if len(result.Replicas) != 2 || result.Replicas[1].Provider != goodProvider {
		t.Fatalf("the good replica must still be delivered: %+v", result.Replicas)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(hits) != 1 || !strings.HasPrefix(hits[0], "PUT /envelopes/") {
		t.Fatalf("exactly the good replica's envelope must reach the mailbox: %v", hits)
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

// A placed group is resumed, not signed again: the second run with the same
// request submits nothing, reports the group as placed, and delivers again.
func TestSubmitGroupResumesAPlacedGroupWithoutSigningAgain(t *testing.T) {
	ctx := context.Background()
	chain := newFakeChain()
	server := httptest.NewServer(chain.handler())
	defer server.Close()
	var seed [32]byte
	for i := range seed {
		seed[i] = 0x46
	}
	client, err := NewClient(server.URL, seed[:], http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	goodPublic, _, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	providers := [][32]byte{{0xa1}, {0xa2}}

	var mu sync.Mutex
	var hits int
	mailbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer mailbox.Close()

	salts := [][]byte{make([]byte, SaltLen), make([]byte, SaltLen)}
	salts[1][0] = 2
	specs := []SpecInputs{
		groupSpec("e2e00000-0000-4000-8000-0000000000c1"),
		groupSpec("e2e00000-0000-4000-8000-0000000000c2"),
	}
	var specHashes [][32]byte
	for i := range specs {
		specBytes, err := BuildSpecBytes(specs[i], salts[i])
		if err != nil {
			t.Fatal(err)
		}
		specHashes = append(specHashes, mustSpecHash(t, specBytes))
	}
	commitment := GroupCommitment(specHashes)
	account := client.Account()
	leaseIDs := []uint64{4294967601, 4294967602}

	chain.mu.Lock()
	chain.storage[blockchainbridge.OnChainSchedulingEnabledStorageKey()] = []byte{1}
	for i := range specs {
		chain.storage[blockchainbridge.EncryptionKeysStorageKey(providers[i])] = goodPublic.Bytes()
		lease := make([]byte, 105)
		copy(lease[:32], providers[i][:])
		copy(lease[32:64], account[:])
		copy(lease[64:96], specHashes[i][:])
		binary.LittleEndian.PutUint32(lease[96:100], 100)
		binary.LittleEndian.PutUint32(lease[100:104], 5100)
		chain.storage[blockchainbridge.LeaseStorageKey(leaseIDs[i])] = lease
	}
	chain.onSubmit = func(f *fakeChain) {
		call := callOfSubmitted(f.submitted[len(f.submitted)-1])
		requestHash := blockchainbridge.ReplicaGroupRequestHash(call)
		record := append([]byte{}, requestHash[:]...)
		record = append(record, 0x08)
		for _, h := range specHashes {
			record = append(record, h[:]...)
		}
		record = append(record, 0x08)
		for _, id := range leaseIDs {
			var lid [8]byte
			binary.LittleEndian.PutUint64(lid[:], id)
			record = append(record, lid[:]...)
		}
		f.storage[blockchainbridge.ScheduledGroupStorageKey(account, commitment)] = record
	}
	chain.mu.Unlock()

	opts := GroupSubmitOptions{
		Replicas:     specs,
		Salts:        salts,
		Params:       groupParams(mailbox.URL),
		WaitTimeout:  5 * time.Second,
		PollInterval: 10 * time.Millisecond,
	}
	if placed, err := client.GroupPlaced(ctx, opts); err != nil || placed {
		t.Fatalf("before the first run nothing is placed: placed=%v err=%v", placed, err)
	}
	if _, err := SubmitGroup(ctx, client, opts); err != nil {
		t.Fatalf("first run: %v", err)
	}
	if placed, err := client.GroupPlaced(ctx, opts); err != nil || !placed {
		t.Fatalf("after the first run the group is placed: placed=%v err=%v", placed, err)
	}
	result, err := SubmitGroup(ctx, client, opts)
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if !result.DeliveryComplete() {
		t.Fatalf("the resumed run must deliver every replica: %+v", result.Replicas)
	}
	chain.mu.Lock()
	submitted := len(chain.submitted)
	chain.mu.Unlock()
	if submitted != 1 {
		t.Fatalf("a placed group must not be signed again: %d submissions", submitted)
	}
	mu.Lock()
	if hits != 4 {
		mu.Unlock()
		t.Fatalf("both runs deliver both replicas: want 4 envelopes, got %d", hits)
	}
	mu.Unlock()

	// Scheduling switched off: a placed group still resumes, nothing is signed.
	chain.mu.Lock()
	chain.storage[blockchainbridge.OnChainSchedulingEnabledStorageKey()] = []byte{0}
	chain.mu.Unlock()
	if _, err := SubmitGroup(ctx, client, opts); err != nil {
		t.Fatalf("a placed group resumes with scheduling off: %v", err)
	}
	chain.mu.Lock()
	submitted = len(chain.submitted)
	chain.mu.Unlock()
	if submitted != 1 {
		t.Fatalf("no signature with scheduling off either: %d submissions", submitted)
	}

	// One replica's lease has completed: it is refused, not reported delivered.
	chain.mu.Lock()
	ended := append([]byte{}, chain.storage[blockchainbridge.LeaseStorageKey(leaseIDs[1])]...)
	ended[104] = 2
	chain.storage[blockchainbridge.LeaseStorageKey(leaseIDs[1])] = ended
	chain.mu.Unlock()
	mu.Lock()
	before := hits
	mu.Unlock()
	_, err = SubmitGroup(ctx, client, opts)
	if !errors.Is(err, ErrLeaseEnded) {
		t.Fatalf("an ended lease must be refused, not delivered: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != before+1 {
		t.Fatalf("only the live replica is delivered: %d new envelopes", hits-before)
	}
}
