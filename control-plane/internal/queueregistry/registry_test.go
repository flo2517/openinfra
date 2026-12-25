package queueregistry

import (
	"errors"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/pkg/tenantclient"
)

// fakeChain is the finalized registry. It can be told to fail.
type fakeChain struct {
	records   map[[32]byte]Record
	height    uint64
	fail      bool // height and queue reads fail
	failQueue bool // only the queue read fails
}

func (c *fakeChain) Queue(_, id [32]byte) (Record, error) {
	if c.fail || c.failQueue {
		return Record{}, errors.New("rpc down")
	}
	return c.records[id], nil
}

func (c *fakeChain) FinalizedHeight() (uint64, error) {
	if c.fail {
		return 0, errors.New("rpc down")
	}
	return c.height, nil
}

type fixture struct {
	chain    *fakeChain
	queueID  []byte
	owner    [32]byte
	policy   tenantclient.QueuePolicy
	replicas [32]byte
	producer []byte
	consumer [32]byte
}

// newFixture registers the queue on the fake chain with the commitment the
// owner's policy and replica set give.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	ck, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{queueID: []byte("orders"), owner: [32]byte{1}, consumer: [32]byte{2}, producer: ck.PublicKey()}
	f.policy = tenantclient.QueuePolicy{
		ReplicationFactor: 5, WriteQuorum: 3, RetentionDays: 14, MaxReceives: 3, MaxBytes: 1 << 20,
		Owner: f.owner, Producers: [][]byte{f.producer}, Consumers: [][32]byte{f.consumer},
	}
	rs, err := tenantclient.ReplicaSetCommitment([][32]byte{{9}, {8}})
	if err != nil {
		t.Fatal(err)
	}
	f.replicas = rs
	ph, err := tenantclient.PolicyHash(f.policy)
	if err != nil {
		t.Fatal(err)
	}
	commitment := tenantclient.QueueCommitment(f.queueID, f.owner, rs, ph)
	f.chain = &fakeChain{height: 1000, records: map[[32]byte]Record{
		tenantclient.QueueIDHash(f.owner, f.queueID): {Found: true, Commitment: commitment},
	}}
	return f
}

func TestAdmitAcceptsTheCommittedPolicy(t *testing.T) {
	f := newFixture(t)
	a, err := Admit(f.chain, f.queueID, f.policy, f.replicas)
	if err != nil {
		t.Fatal(err)
	}
	if !a.AllowsProducer(f.producer) || !a.AllowsConsumer(f.consumer) {
		t.Fatal("listed producer and consumer must be allowed")
	}
}

func TestUnlistedProducerAndConsumerAreRefused(t *testing.T) {
	f := newFixture(t)
	a, err := Admit(f.chain, f.queueID, f.policy, f.replicas)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := compositesig.GenerateKey(compositesig.Composite65)
	if a.AllowsProducer(other.PublicKey()) {
		t.Fatal("an unlisted producer must be refused")
	}
	if a.AllowsConsumer([32]byte{7}) {
		t.Fatal("an unlisted consumer must be refused")
	}
}

func TestUnknownQueueRefused(t *testing.T) {
	f := newFixture(t)
	f.chain.records = map[[32]byte]Record{}
	if _, err := Admit(f.chain, f.queueID, f.policy, f.replicas); !errors.Is(err, ErrUnknownQueue) {
		t.Fatalf("want unknown queue, got %v", err)
	}
}

func TestRetiredQueueRefused(t *testing.T) {
	f := newFixture(t)
	id := tenantclient.QueueIDHash(f.owner, f.queueID)
	rec := f.chain.records[id]
	rec.Retired = true
	f.chain.records[id] = rec
	if _, err := Admit(f.chain, f.queueID, f.policy, f.replicas); !errors.Is(err, ErrRetired) {
		t.Fatalf("want retired, got %v", err)
	}
}

// A policy that adds a producer without a new on-chain commitment does not match.
func TestPolicyChangeWithoutNewCommitmentRefused(t *testing.T) {
	f := newFixture(t)
	extra, _ := compositesig.GenerateKey(compositesig.Composite65)
	changed := f.policy
	changed.Producers = [][]byte{f.producer, extra.PublicKey()}
	if _, err := Admit(f.chain, f.queueID, changed, f.replicas); !errors.Is(err, ErrCommitment) {
		t.Fatalf("want commitment mismatch, got %v", err)
	}
}

func TestChainUnreadableRefuses(t *testing.T) {
	f := newFixture(t)
	f.chain.fail = true
	if _, err := Admit(f.chain, f.queueID, f.policy, f.replicas); !errors.Is(err, ErrChainUnreadable) {
		t.Fatalf("want unreadable refusal, got %v", err)
	}
}

// Renewal: an admission older than RenewEvery is re-read from the chain and
// renewed, so it holds for as long as the chain still matches.
func TestRenewalKeepsAdmissionAlive(t *testing.T) {
	f := newFixture(t)
	a, err := Admit(f.chain, f.queueID, f.policy, f.replicas)
	if err != nil {
		t.Fatal(err)
	}
	for h := uint64(1000); h < 10000; h += 50 {
		f.chain.height = h
		if err := a.Current(f.chain); err != nil {
			t.Fatalf("height %d: an unchanged commitment must keep the admission: %v", h, err)
		}
	}
	if a.AdmittedAt < 9950-RenewEvery {
		t.Fatalf("renewal must move AdmittedAt forward, got %d", a.AdmittedAt)
	}
}

// Before RenewEvery blocks the node does not re-read, so a change is seen at the next renewal.
func TestNoRereadBeforeRenewEvery(t *testing.T) {
	f := newFixture(t)
	a, err := Admit(f.chain, f.queueID, f.policy, f.replicas)
	if err != nil {
		t.Fatal(err)
	}
	f.chain.failQueue = true
	f.chain.height = a.AdmittedAt + RenewEvery - 1
	if err := a.Current(f.chain); err != nil {
		t.Fatalf("before the renewal point no read is needed: %v", err)
	}
}

// Lapse: the commitment changed on chain (owner's new policy not yet admitted).
func TestRenewalRefusesChangedCommitment(t *testing.T) {
	f := newFixture(t)
	a, err := Admit(f.chain, f.queueID, f.policy, f.replicas)
	if err != nil {
		t.Fatal(err)
	}
	id := tenantclient.QueueIDHash(f.owner, f.queueID)
	rec := f.chain.records[id]
	rec.Commitment = [32]byte{0xEE}
	f.chain.records[id] = rec
	f.chain.height = a.AdmittedAt + RenewEvery
	if err := a.Current(f.chain); !errors.Is(err, ErrCommitment) {
		t.Fatalf("want commitment refusal, got %v", err)
	}
}

// Lapse: the queue is retired.
func TestRenewalRefusesRetiredQueue(t *testing.T) {
	f := newFixture(t)
	a, err := Admit(f.chain, f.queueID, f.policy, f.replicas)
	if err != nil {
		t.Fatal(err)
	}
	id := tenantclient.QueueIDHash(f.owner, f.queueID)
	rec := f.chain.records[id]
	rec.Retired = true
	f.chain.records[id] = rec
	f.chain.height = a.AdmittedAt + RenewEvery
	if err := a.Current(f.chain); !errors.Is(err, ErrRetired) {
		t.Fatalf("want retired refusal, got %v", err)
	}
}

// Lapse: the queue is no longer in the registry.
func TestRenewalRefusesUnknownQueue(t *testing.T) {
	f := newFixture(t)
	a, err := Admit(f.chain, f.queueID, f.policy, f.replicas)
	if err != nil {
		t.Fatal(err)
	}
	f.chain.records = map[[32]byte]Record{}
	f.chain.height = a.AdmittedAt + RenewEvery
	if err := a.Current(f.chain); !errors.Is(err, ErrUnknownQueue) {
		t.Fatalf("want unknown queue refusal, got %v", err)
	}
}

// A failed read at the renewal point keeps the admission; a later read renews it.
func TestReadFailureAtRenewalIsRetried(t *testing.T) {
	f := newFixture(t)
	a, err := Admit(f.chain, f.queueID, f.policy, f.replicas)
	if err != nil {
		t.Fatal(err)
	}
	f.chain.height = a.AdmittedAt + RenewEvery
	f.chain.failQueue = true
	if err := a.Current(f.chain); err != nil {
		t.Fatalf("one failed read at block 100 must not stop the queue: %v", err)
	}
	if a.AdmittedAt != 1000 {
		t.Fatalf("a failed read must not move AdmittedAt, got %d", a.AdmittedAt)
	}
	f.chain.height = a.AdmittedAt + RenewEvery + 50
	f.chain.failQueue = false
	if err := a.Current(f.chain); err != nil {
		t.Fatalf("the retry succeeds: %v", err)
	}
	if a.AdmittedAt != 1150 {
		t.Fatalf("the successful retry renews from its height, got %d", a.AdmittedAt)
	}
}

// Reads failing all the way to LapseAfter lapse the admission for good, even if they recover later.
func TestReadFailuresLapseForGoodAtLapseAfter(t *testing.T) {
	f := newFixture(t)
	a, err := Admit(f.chain, f.queueID, f.policy, f.replicas)
	if err != nil {
		t.Fatal(err)
	}
	f.chain.failQueue = true
	f.chain.height = a.AdmittedAt + LapseAfter - 1
	if err := a.Current(f.chain); err != nil {
		t.Fatalf("just before LapseAfter the admission holds: %v", err)
	}
	f.chain.height = a.AdmittedAt + LapseAfter
	if err := a.Current(f.chain); !errors.Is(err, ErrLapsed) {
		t.Fatalf("want lapse at LapseAfter, got %v", err)
	}
	f.chain.failQueue = false
	if err := a.Current(f.chain); !errors.Is(err, ErrLapsed) {
		t.Fatalf("a lapse is for good, even after the chain reads again: %v", err)
	}
}

// An unreadable head refuses the call, since the age cannot be checked.
func TestUnreadableHeadRefuses(t *testing.T) {
	f := newFixture(t)
	a, err := Admit(f.chain, f.queueID, f.policy, f.replicas)
	if err != nil {
		t.Fatal(err)
	}
	f.chain.fail = true
	if err := a.Current(f.chain); !errors.Is(err, ErrChainUnreadable) {
		t.Fatalf("unreadable head must refuse, got %v", err)
	}
}

// A changed commitment lapses at once and stays lapsed when the chain matches again.
func TestChangedCommitmentLapsesForGood(t *testing.T) {
	f := newFixture(t)
	a, err := Admit(f.chain, f.queueID, f.policy, f.replicas)
	if err != nil {
		t.Fatal(err)
	}
	id := tenantclient.QueueIDHash(f.owner, f.queueID)
	good := f.chain.records[id]
	bad := good
	bad.Commitment = [32]byte{0xEE}
	f.chain.records[id] = bad
	f.chain.height = a.AdmittedAt + RenewEvery
	if err := a.Current(f.chain); !errors.Is(err, ErrCommitment) {
		t.Fatalf("want commitment refusal, got %v", err)
	}
	f.chain.records[id] = good
	f.chain.height++
	if err := a.Current(f.chain); !errors.Is(err, ErrCommitment) {
		t.Fatalf("the lapse must stick after the chain matches again: %v", err)
	}
}
