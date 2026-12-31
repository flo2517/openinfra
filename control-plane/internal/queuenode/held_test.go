package queuenode

import (
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuequery"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

var pathHeldEntry = "/" + ServiceName + "/HeldEntry"

// heldReq builds a query signed by the fixture's producer key.
func (f *fixture) heldReq(t *testing.T, seq uint64, genesis, provider [32]byte, validUntil uint64) *queuev1.HeldEntryRequest {
	t.Helper()
	sid := f.producer.ShortID()
	q := &queuev1.HeldEntryRequest{
		QueueId: f.queueID, ProducerKey: sid[:], Sequence: seq,
		Genesis: genesis[:], Provider: provider[:], ValidUntil: validUntil,
		CompositePublicKey: f.producer.PublicKey(),
	}
	sig, err := f.producer.Sign(queuequery.Context, queuequery.Core(q))
	if err != nil {
		t.Fatal(err)
	}
	q.QuerySignature = sig
	return q
}

func (f *fixture) held(t *testing.T, q *queuev1.HeldEntryRequest) (*queuev1.HeldEntryResponse, error) {
	t.Helper()
	body, err := proto.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	var resp queuev1.HeldEntryResponse
	err = f.conn.Invoke(t.Context(), pathHeldEntry, body, &resp)
	return &resp, err
}

func (f *fixture) validUntil() uint64 { return uint64(f.now.Add(time.Minute).Unix()) }

// A held entry answers with its digest, and an empty sequence answers nothing.
func TestHeldEntryAnswersWithTheDigestOnly(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	e := f.appendOK(t, 1, [32]byte{}, []byte("ct"))
	want, _ := queueentry.EntryHash(e)

	got, err := f.held(t, f.heldReq(t, 1, f.genesis, f.provider, f.validUntil()))
	if err != nil || !got.Held || string(got.EntryDigest) != string(want[:]) {
		t.Fatalf("held at 1: %+v %v", got, err)
	}
	none, err := f.held(t, f.heldReq(t, 2, f.genesis, f.provider, f.validUntil()))
	if err != nil || none.Held || len(none.EntryDigest) != 0 {
		t.Fatalf("nothing at 2: %+v %v", none, err)
	}
	if none.FinalizedHeight == 0 {
		t.Fatal("the answer must carry the finalized height")
	}
}

// The query works after the entry's deadline and with no lease.
func TestHeldEntryWorksAfterTheDeadlineAndWithoutALease(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	f.appendOK(t, 1, [32]byte{}, []byte("ct"))
	f.registry = fakeRegistry{height: 1200} // past the entry's deadline 1000
	f.start(t)                              // a restart picks up the new height and leases
	f.leases = fakeLeases{}                 // no lease at all
	got, err := f.held(t, f.heldReq(t, 1, f.genesis, f.provider, f.validUntil()))
	if err != nil || !got.Held {
		t.Fatalf("a query past the deadline and without a lease must answer: %+v %v", got, err)
	}
}

// A query not signed by the producer, or for another chain or node, is refused.
func TestHeldEntryRefusesAForgedOrMisdirectedQuery(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	f.appendOK(t, 1, [32]byte{}, []byte("ct"))

	forged := f.heldReq(t, 1, f.genesis, f.provider, f.validUntil())
	forged.QuerySignature[0] ^= 0xFF
	if _, err := f.held(t, forged); codeOf(err) != codes.PermissionDenied {
		t.Fatalf("a forged signature must be refused: %v", err)
	}
	if _, err := f.held(t, f.heldReq(t, 1, [32]byte{9}, f.provider, f.validUntil())); codeOf(err) != codes.PermissionDenied {
		t.Fatalf("another chain must be refused: %v", err)
	}
	if _, err := f.held(t, f.heldReq(t, 1, f.genesis, [32]byte{9}, f.validUntil())); codeOf(err) != codes.PermissionDenied {
		t.Fatalf("another provider must be refused: %v", err)
	}
}

// A query lives at most 300 seconds ahead and must not be expired.
func TestHeldEntryRefusesBadValidity(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	f.appendOK(t, 1, [32]byte{}, []byte("ct"))
	long := f.heldReq(t, 1, f.genesis, f.provider, uint64(f.now.Add(301*time.Second).Unix()))
	if _, err := f.held(t, long); codeOf(err) != codes.PermissionDenied {
		t.Fatalf("a query over 300 s must be refused: %v", err)
	}
	expired := f.heldReq(t, 1, f.genesis, f.provider, uint64(f.now.Add(-time.Second).Unix()))
	if _, err := f.held(t, expired); codeOf(err) != codes.PermissionDenied {
		t.Fatalf("an expired query must be refused: %v", err)
	}
}

// Only a listed producer can ask about its own chain.
func TestHeldEntryRefusesAnUnlistedProducer(t *testing.T) {
	f := newFixture(t)
	f.admissions = fakeAdmissions{}
	f.start(t)
	if _, err := f.held(t, f.heldReq(t, 1, f.genesis, f.provider, f.validUntil())); codeOf(err) != codes.PermissionDenied {
		t.Fatalf("an unadmitted queue must be refused: %v", err)
	}
}

// Queries are rate-bounded per producer.
func TestHeldEntryIsRateLimitedPerProducer(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	f.appendOK(t, 1, [32]byte{}, []byte("ct"))
	var last error
	for i := 0; i < queryPerProducerPerMinute+1; i++ {
		_, last = f.held(t, f.heldReq(t, 1, f.genesis, f.provider, f.validUntil()))
	}
	if codeOf(last) != codes.ResourceExhausted {
		t.Fatalf("the query beyond the per-producer bound must be refused, got %v", last)
	}
}

func codeOf(err error) codes.Code {
	st, _ := status.FromError(err)
	return st.Code()
}

// A producer the owner did not list takes nothing from the limit that the
// listed ones share: any key can sign a query, so keys made for the purpose
// could otherwise shut the listed producers out.
func TestUnlistedProducersTakeNothingFromTheQueryLimit(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	f.appendOK(t, 1, [32]byte{}, []byte("ct"))
	listed := f.producer
	stranger, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	f.producer = stranger
	for i := 0; i < queryPerProducerPerMinute+1; i++ {
		if _, err := f.held(t, f.heldReq(t, 1, f.genesis, f.provider, f.validUntil())); codeOf(err) != codes.PermissionDenied {
			t.Fatalf("query %d of an unlisted producer: %v", i, err)
		}
	}
	f.node.held.mu.Lock()
	counted, keys := len(f.node.held.node), len(f.node.held.perKey)
	f.node.held.mu.Unlock()
	if counted != 0 || keys != 0 {
		t.Fatalf("unlisted queries took %d places of the node's limit and %d keys", counted, keys)
	}
	f.producer = listed
	if _, err := f.held(t, f.heldReq(t, 1, f.genesis, f.provider, f.validUntil())); err != nil {
		t.Fatalf("the listed producer was refused: %v", err)
	}
}
