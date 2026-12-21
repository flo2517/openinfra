package queueregistry

import (
	"errors"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/pkg/tenantclient"
)

// fakeChain is the finalized registry. It can be told to fail.
type fakeChain struct {
	records map[[32]byte]Record
	height  uint64
	fail    bool
}

func (c *fakeChain) Queue(id [32]byte) (Record, error) {
	if c.fail {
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
		ReplicationFactor: 5, WriteQuorum: 3, RetentionDays: 14, MaxReceives: 3,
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
		tenantclient.QueueIDHash(f.owner, f.queueID): {Found: true, Owner: f.owner, Commitment: commitment},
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

// A removed consumer loses access once the admission is older than MaxAge.
func TestStaleAdmissionIsRefused(t *testing.T) {
	f := newFixture(t)
	a, err := Admit(f.chain, f.queueID, f.policy, f.replicas)
	if err != nil {
		t.Fatal(err)
	}
	f.chain.height = a.AdmittedAt + MaxAge
	if err := a.Current(f.chain); err != nil {
		t.Fatalf("at the limit the admission still holds: %v", err)
	}
	f.chain.height = a.AdmittedAt + MaxAge + 1
	if err := a.Current(f.chain); !errors.Is(err, ErrStale) {
		t.Fatalf("want stale, got %v", err)
	}
	f.chain.fail = true
	if err := a.Current(f.chain); !errors.Is(err, ErrChainUnreadable) {
		t.Fatalf("an unreadable chain must refuse, got %v", err)
	}
}
