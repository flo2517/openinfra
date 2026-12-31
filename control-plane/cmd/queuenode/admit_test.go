package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/pkg/tenantclient"
)

// movingChain is a registry whose records, height and read failures the test sets.
type movingChain struct {
	records  map[[32]byte]queueregistry.Record
	height   uint64
	queueErr error
	headErr  error
}

func (c *movingChain) Queue(_, id [32]byte) (queueregistry.Record, error) {
	return c.records[id], c.queueErr
}
func (c *movingChain) FinalizedHeight() (uint64, error) { return c.height, c.headErr }

// ownerBundle writes one owner's signed bundle, puts its commitment on the chain, and returns its path, its queue id
// and the id the chain files it under.
func (c *movingChain) ownerBundle(t *testing.T) (path string, queueID []byte, id [32]byte) {
	t.Helper()
	key, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	owner := [32]byte(key.PublicKey()[:32])
	pol := tenantclient.QueuePolicy{ReplicationFactor: 5, WriteQuorum: 3, RetentionDays: 14, MaxReceives: 3, MaxBytes: 2 << 20,
		Owner: owner, Producers: [][]byte{key.PublicKey()}, Consumers: [][32]byte{{2}}}
	b, err := queueregistry.NewBundle(key, [32]byte(key.PublicKey()[:32]), [32]byte{7}, 1, pol, [32]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	h, err := tenantclient.PolicyHash(pol)
	if err != nil {
		t.Fatal(err)
	}
	id = tenantclient.QueueIDHash(owner, b.QueueID)
	c.records[id] = queueregistry.Record{Found: true, Version: 1, Commitment: tenantclient.QueueCommitment(b.QueueID, owner, b.ReplicaSet, h)}
	raw, err := queueregistry.MarshalBundle(b)
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, b.QueueID, id
}

// moveOn is the chain after the owner changed the policy: the old bundle no longer matches.
func (c *movingChain) moveOn(id [32]byte) {
	rec := c.records[id]
	rec.Version, rec.Commitment = rec.Version+1, [32]byte{0xEE}
	c.records[id] = rec
}

// one customer's old bundle, or a file that is not a bundle, does not stop the other customers' queues.
func TestOneRefusedBundleDoesNotStopTheOthers(t *testing.T) {
	c := &movingChain{records: map[[32]byte]queueregistry.Record{}, height: 10}
	oldPath, oldQueue, oldID := c.ownerBundle(t)
	goodPath, goodQueue, _ := c.ownerBundle(t)
	c.moveOn(oldID)
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	admissions := queueregistry.NewStore()
	got, err := admitBundles(c, admissions, []string{oldPath, bad, goodPath}, c.height, &out)
	if err != nil || len(got) != 1 {
		t.Fatalf("admitted %d, err %v", len(got), err)
	}
	if _, ok := admissions.Admitted(goodQueue); !ok {
		t.Fatal("the good queue must be served")
	}
	if _, ok := admissions.Admitted(oldQueue); ok {
		t.Fatal("the old bundle must not be served")
	}
	if !strings.Contains(out.String(), oldPath) || !strings.Contains(out.String(), bad) {
		t.Fatalf("each refused file must be named, got %q", out.String())
	}
	if _, err := admitBundles(c, queueregistry.NewStore(), []string{oldPath}, c.height, &out); err == nil {
		t.Fatal("a node with no admitted queue must not start")
	}
}

// A chain that cannot be read says nothing about a bundle: the start stops, and no queue is left out for it.
func TestAnUnreadableChainAtStartLeavesNoQueueOut(t *testing.T) {
	c := &movingChain{records: map[[32]byte]queueregistry.Record{}, height: 10}
	path, _, _ := c.ownerBundle(t)
	c.queueErr = errors.New("timeout")
	if _, err := admitBundles(c, queueregistry.NewStore(), []string{path}, c.height, &bytes.Buffer{}); !errors.Is(err, queueregistry.ErrChainUnreadable) {
		t.Fatalf("want the chain error, got %v", err)
	}
}

// a node that gets no request still learns before a sweep that the chain has moved on.
func TestARefreshLapsesAQueueWithNoRequest(t *testing.T) {
	c := &movingChain{records: map[[32]byte]queueregistry.Record{}, height: 10}
	path, queue, id := c.ownerBundle(t)
	admissions := queueregistry.NewStore()
	byQueue, err := admitBundles(c, admissions, []string{path}, c.height, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	a, _ := admissions.Admitted(queue)
	c.moveOn(id)
	c.height += queueregistry.RenewEvery
	c.headErr = errors.New("timeout")
	if err := refreshAdmissions(c, admissions, byQueue); err == nil || a.Lapsed() {
		t.Fatalf("an unreadable chain must stop the sweep and lapse nothing, got err %v", err)
	}
	c.headErr = nil
	if err := refreshAdmissions(c, admissions, byQueue); err != nil || !a.Lapsed() {
		t.Fatalf("the admission must lapse, got lapsed %v err %v", a.Lapsed(), err)
	}
}
