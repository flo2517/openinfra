package queuenode

import (
	"errors"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/openinfra/network/internal/queueentry"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// QG234: an append from a producer whose classic key is no longer in force is refused at once, without waiting
// for the policy to change.
func TestQG234RetiredProducerKeyIsRefused(t *testing.T) {
	f := newFixture(t)
	f.retired = map[[32]byte]bool{}
	classic := classicOf(t, f)
	f.retired[classic] = true
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.PermissionDenied, "append from a producer whose key is no longer in force")
}

// QG234: a current key is accepted; the check changes nothing for a producer that has not rotated.
func TestQG234CurrentProducerKeyIsAccepted(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	if err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7); err != nil {
		t.Fatalf("a current producer key must be accepted: %v", err)
	}
}

// QG234: a chain that cannot be read refuses the append as unavailable, not as accepted.
func TestQG234UnreadableKeyChainRefusesAsUnavailable(t *testing.T) {
	f := newFixture(t)
	f.keyErr = errors.New("chain down")
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.Unavailable, "append while the key cannot be checked")
}

// classicOf is the Ed25519 part of the fixture's producer key: the first 32 bytes of its composite public key.
func classicOf(t *testing.T, f *fixture) [32]byte {
	t.Helper()
	var k [32]byte
	copy(k[:], f.producer.PublicKey()[:32])
	return k
}

// QG234: the answer is kept for one read window, so a rotated-out key can write for at most that window, and a
// sender pays about one read per window. After the window the key is refused.
func TestQG234AnswerIsKeptForOneWindow(t *testing.T) {
	f := newFixture(t)
	f.retired = map[[32]byte]bool{}
	f.start(t)
	req1, e1 := f.appendReq(t, 1, [32]byte{}, []byte("ct1"))
	if err := f.signed(t, PathAppend, req1, &queuev1.AppendResponse{}, f.caller, 7); err != nil {
		t.Fatalf("first append: %v", err)
	}
	prev := producerKeyEntryHash(t, e1)
	f.retired[classicOf(t, f)] = true // rotated out during the window
	req2, _ := f.appendReq(t, 2, prev, []byte("ct2"))
	if err := f.signed(t, PathAppend, req2, &queuev1.AppendResponse{}, f.caller, 7); err != nil {
		t.Fatalf("inside the window the kept answer still stands: %v", err)
	}
	if f.keyReads != 1 {
		t.Fatalf("two appends inside one window must cost one chain read, cost %d", f.keyReads)
	}
	f.now = f.now.Add(readCacheTTL + time.Second)
	prev2 := producerKeyEntryHash(t, e1) // any prev: the key check runs before the chain check on the entry
	req3, _ := f.appendReq(t, 3, prev2, []byte("ct3"))
	err := f.signed(t, PathAppend, req3, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.PermissionDenied, "after the window the rotated-out key is refused")
}

// QG234: junk that fails the signature costs no chain read, even from a rotated-out key.
func TestQG234BadSignatureCostsNoChainRead(t *testing.T) {
	f := newFixture(t)
	f.retired = map[[32]byte]bool{}
	f.retired[classicOf(t, f)] = true
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	req.ProducerSignature = []byte("not a signature")
	err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.PermissionDenied, "append with a bad signature")
	if f.keyReads != 0 {
		t.Fatalf("a bad signature must cost no chain read, cost %d", f.keyReads)
	}
}

func producerKeyEntryHash(t *testing.T, e queueentry.Entry) [32]byte {
	t.Helper()
	h, err := queueentry.EntryHash(e)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// Read limits: a read limit is an answer to retry, not a refusal. A spent read budget is ResourceExhausted.
func TestSpentReadBudgetAnswersRetry(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	src := sourceKey(net.ParseIP("127.0.0.1"))
	for i := 0; ; i++ {
		if i > 10000 {
			t.Fatal("the read budget never runs out")
		}
		if !f.node.sourceReads.allow(f.now, src) {
			break
		}
	}
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.ResourceExhausted, "append while the source's read budget is spent")
}

// Read limits: a chain read that finds every read slot busy is Unavailable, which the sender retries.
func TestBusyReadsAnswerRetry(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	for i := 0; i < maxReadsInFlight; i++ {
		f.node.readSlots <- struct{}{}
	}
	defer func() {
		for i := 0; i < maxReadsInFlight; i++ {
			<-f.node.readSlots
		}
	}()
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.Unavailable, "append while every chain read is busy")
}

// Read limits: the mapping keeps a read limit's code and maps any other failure as before.
func TestLimitKeepsItsCode(t *testing.T) {
	if got := limitOrAdmitError(status.Error(codes.ResourceExhausted, "limit")); status.Code(got) != codes.ResourceExhausted {
		t.Fatalf("a read limit must keep ResourceExhausted, got %v", status.Code(got))
	}
	if got := limitOrAdmitError(errors.New("retired")); status.Code(got) != codes.PermissionDenied {
		t.Fatalf("a refusal must stay PermissionDenied, got %v", status.Code(got))
	}
}
