package queueregistry

import (
	"errors"
	"testing"

	"github.com/openinfra/network/pkg/tenantclient"
)

// A refused renewal lapses the admission for good, and the admission says so: the
// sweep must not free by the reader list of a lapsed admission.
func TestALapsedAdmissionSaysSo(t *testing.T) {
	f := newFixture(t)
	a, err := Admit(f.chain, f.queueID, f.policy, f.replicas)
	if err != nil {
		t.Fatal(err)
	}
	if a.Lapsed() {
		t.Fatal("a fresh admission is not lapsed")
	}
	id := tenantclient.QueueIDHash(f.owner, f.queueID)
	rec := f.chain.records[id]
	rec.Commitment = [32]byte{0xEE}
	f.chain.records[id] = rec
	f.chain.height = a.AdmittedAt + RenewEvery
	if err := a.Current(f.chain); !errors.Is(err, ErrCommitment) {
		t.Fatalf("want commitment refusal, got %v", err)
	}
	if !a.Lapsed() {
		t.Fatal("a refused renewal must mark the admission lapsed")
	}
}
