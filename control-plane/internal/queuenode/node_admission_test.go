package queuenode

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueregistry"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
	"google.golang.org/grpc/codes"
)

// failingRegistry is a chain that cannot be read.
type failingRegistry struct{}

func (failingRegistry) Queue(_, _ [32]byte) (queueregistry.Record, error) {
	return queueregistry.Record{}, errors.New("rpc down")
}

func (failingRegistry) FinalizedHeight() (uint64, error) { return 0, errors.New("rpc down") }

// Q1: an Append from a producer the owner did not list is refused.
func TestQ1UnlistedProducerRefused(t *testing.T) {
	f := newFixture(t)
	other, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	f.admissions = admitFor(f.queueID, other.PublicKey(), f.account)
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	err = f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.PermissionDenied, "append from an unlisted producer")
}

// Q1: a queue the node has not admitted refuses everything.
func TestQ1UnadmittedQueueRefused(t *testing.T) {
	f := newFixture(t)
	f.admissions = fakeAdmissions{}
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.PermissionDenied, "append to an unadmitted queue")
}

// Q1: an unreadable chain refuses, even for a listed producer.
func TestQ1UnreadableChainRefused(t *testing.T) {
	f := newFixture(t)
	f.registry = failingRegistry{}
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.Unavailable, "append with an unreadable chain")
}

// Q1: an admission older than the allowed delay refuses until re-admitted.
func TestQ1StaleAdmissionRefused(t *testing.T) {
	f := newFixture(t)
	f.admissions["orders"].AdmittedAt = 1
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.PermissionDenied, "append on a stale admission")
}

// Q1: a caller the owner did not list as consumer cannot receive, even with the lease.
func TestQ1UnlistedConsumerReceiveRefused(t *testing.T) {
	f := newFixture(t)
	f.appendOK(t, 1, [32]byte{}, []byte("ct"))
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	var other [32]byte
	copy(other[:], stranger.Public().(ed25519.PublicKey))
	f.admissions = admitFor(f.queueID, f.producer.PublicKey(), other)
	f.start(t)
	sid := f.producer.ShortID()
	rr := &queuev1.ReceiveRequest{QueueId: f.queueID, ProducerKey: sid[:], VisibilityBlocks: 10, MaxReceives: 3}
	err := f.signed(t, PathReceive, rr, &queuev1.ReceiveResponse{}, f.caller, 7)
	wantCode(t, err, codes.PermissionDenied, "receive by an unlisted consumer")
}

// Amendment 4: an entry whose deadline is at or below the finalized height is refused.
func TestAppendPastItsDeadlineRefused(t *testing.T) {
	f := newFixture(t)
	f.registry = fakeRegistry{height: 1000}
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct")) // deadline 1000
	err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.FailedPrecondition, "append at the deadline")
}

// An unreadable chain refuses the append. The admission reads the same chain,
// so it refuses first; either refusal is a refusal.
func TestAppendWithUnreadableHeightRefused(t *testing.T) {
	f := newFixture(t)
	f.registry = failingRegistry{}
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.Unavailable, "append with an unreadable height")
}

// CR30-37: a producer the owner did not list is refused before the admission
// reads the chain. Every append from an unlisted caller used to cost one
// finalized-height read, including the callers that proved nothing about
// themselves beyond their signature.
func TestAnUnlistedProducerCausesNoChainRead(t *testing.T) {
	f := newFixture(t)
	other, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	f.admissions = admitFor(f.queueID, other.PublicKey(), f.account)
	var reads atomic.Int32
	f.registry = countingRegistry{fakeRegistry: fakeRegistry{height: 1}, reads: &reads}
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	err = f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.PermissionDenied, "append from an unlisted producer")
	if n := reads.Load(); n != 0 {
		t.Fatalf("an unlisted producer caused %d chain reads; the list must be checked first", n)
	}
}
