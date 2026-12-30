package queuenode

import (
	"crypto/ed25519"
	"crypto/rand"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/callerauth"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/pkg/tenantclient"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
)

// readerFixture is a fixture whose queue lists the owner (who holds lease 7) and one reader, reader B.
// Its owner's lease is the only lease the reads name; B needs no lease of its own.
func readerFixture(t *testing.T) (*fixture, ed25519.PrivateKey, [32]byte) {
	t.Helper()
	f := newFixture(t)
	bPub, bKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var bAccount [32]byte
	copy(bAccount[:], bPub)
	f.admissions = fakeAdmissions{string(f.queueID): &queueregistry.Admitted{
		QueueID: f.queueID, AdmittedAt: 1000,
		Policy: tenantclient.QueuePolicy{ReplicationFactor: 5, WriteQuorum: 3, RetentionDays: 14, MaxReceives: 3, MaxBytes: 16 << 20,
			Owner: f.account, Producers: [][]byte{f.producer.PublicKey()}, Consumers: [][32]byte{f.account, bAccount}},
	}}
	f.start(t)
	return f, bKey, bAccount
}

// A reader on the list reads and acks under the owner's lease.
func TestAListedReaderReadsAndAcksUnderTheOwnersLease(t *testing.T) {
	f, bKey, _ := readerFixture(t)
	e := f.appendOK(t, 1, [32]byte{}, []byte("for the owner and B"))
	rr := &queuev1.ReceiveRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], VisibilityBlocks: 0, MaxReceives: 3}
	var rresp queuev1.ReceiveResponse
	if err := f.signed(t, PathReceive, rr, &rresp, bKey, 7); err != nil {
		t.Fatalf("a listed reader under the owner's lease must read: %v", err)
	}
	ar := &queuev1.AckRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], Sequence: 1, EntryHash: entryHashOf(t, e)}
	if err := f.signed(t, PathAck, ar, &queuev1.AckResponse{}, bKey, 7); err != nil {
		t.Fatalf("a listed reader must ack under the owner's lease: %v", err)
	}
}

// A caller that is not on the list is refused, and fills no replay record.
func TestAnUnlistedCallerIsRefusedBeforeTheReplayRecord(t *testing.T) {
	f, _, _ := readerFixture(t)
	e := f.appendOK(t, 1, [32]byte{}, []byte("x"))
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	before := dirBytes(t, f.replay)
	rr := &queuev1.ReceiveRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], VisibilityBlocks: 0, MaxReceives: 3}
	wantCode(t, f.signed(t, PathReceive, rr, &queuev1.ReceiveResponse{}, stranger, 7), codes.PermissionDenied, "unlisted caller")
	if dirBytes(t, f.replay) != before {
		t.Fatal("an unlisted caller must fill no replay record")
	}
}

// A listed reader that names a lease of a third party is refused: the lease must belong to the owner.
func TestAListedReaderWithAThirdPartysLeaseIsRefused(t *testing.T) {
	f, bKey, _ := readerFixture(t)
	e := f.appendOK(t, 1, [32]byte{}, []byte("x"))
	var third [32]byte
	third[0] = 9
	f.leases[8] = third
	f.start(t)
	rr := &queuev1.ReceiveRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], VisibilityBlocks: 0, MaxReceives: 3}
	wantCode(t, f.signed(t, PathReceive, rr, &queuev1.ReceiveResponse{}, bKey, 8), codes.PermissionDenied, "third-party lease")
}

// A listed reader that names a lease which has ended (not live on this provider) is refused.
func TestAListedReaderWithAnEndedLeaseIsRefused(t *testing.T) {
	f, bKey, _ := readerFixture(t)
	e := f.appendOK(t, 1, [32]byte{}, []byte("x"))
	rr := &queuev1.ReceiveRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], VisibilityBlocks: 0, MaxReceives: 3}
	wantCode(t, f.signed(t, PathReceive, rr, &queuev1.ReceiveResponse{}, bKey, 99), codes.PermissionDenied, "ended lease")
}

// A reader that was removed from the list is refused under the owner's lease.
func TestARemovedReaderIsRefused(t *testing.T) {
	f, bKey, _ := readerFixture(t)
	e := f.appendOK(t, 1, [32]byte{}, []byte("x"))
	f.admissions = admitFor(f.queueID, f.producer.PublicKey(), f.account)
	f.start(t)
	rr := &queuev1.ReceiveRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], VisibilityBlocks: 0, MaxReceives: 3}
	wantCode(t, f.signed(t, PathReceive, rr, &queuev1.ReceiveResponse{}, bKey, 7), codes.PermissionDenied, "removed reader")
}

// countingRegistry counts the admission's chain reads.
type countingRegistry struct {
	fakeRegistry
	reads *atomic.Int32
}

func (c countingRegistry) FinalizedHeight() (uint64, error) {
	c.reads.Add(1)
	return c.fakeRegistry.FinalizedHeight()
}

// A caller who proved nothing causes no read of the registry, and cannot tell a listed account from another one.
func TestAnUnsignedCallerCausesNoRegistryReadAndLearnsNoList(t *testing.T) {
	f, _, bAccount := readerFixture(t)
	var reads atomic.Int32
	f.registry = countingRegistry{fakeRegistry: fakeRegistry{height: 500}, reads: &reads}
	f.start(t)
	pid := f.producer.ShortID()
	body, err := proto.Marshal(&queuev1.ReceiveRequest{QueueId: f.queueID, ProducerKey: pid[:]})
	if err != nil {
		t.Fatal(err)
	}
	ask := func(account [32]byte) string {
		req := callerauth.Request{Account: account, Provider: f.provider, LeaseID: 7,
			ExpiresAt: uint64(f.now.Add(time.Minute).Unix()), Signature: make([]byte, ed25519.SignatureSize)}
		err := f.send(t, PathReceive, req, body, &queuev1.ReceiveResponse{})
		wantCode(t, err, codes.PermissionDenied, "a call with no valid signature")
		return err.Error()
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if listed, unlisted := ask(bAccount), ask([32]byte(other)); listed != unlisted {
		t.Fatalf("a listed account answers %q, another one %q: the list can be guessed", listed, unlisted)
	}
	if n := reads.Load(); n != 0 {
		t.Fatalf("calls with no valid signature caused %d registry reads, want none", n)
	}
}

// A signed caller who is not on the list causes no read of the registry either.
func TestAnUnlistedCallerCausesNoRegistryRead(t *testing.T) {
	f, _, _ := readerFixture(t)
	var reads atomic.Int32
	f.registry = countingRegistry{fakeRegistry: fakeRegistry{height: 500}, reads: &reads}
	f.start(t)
	_, stranger, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for path, msg := range map[string]proto.Message{
		PathReceive:        &queuev1.ReceiveRequest{QueueId: f.queueID},
		PathAck:            &queuev1.AckRequest{QueueId: f.queueID},
		PathDeadLetters:    &queuev1.DeadLettersRequest{QueueId: f.queueID},
		PathDeadLetterRead: &queuev1.DeadLetterReadRequest{QueueId: f.queueID},
	} {
		wantCode(t, f.signed(t, path, msg, &queuev1.AckResponse{}, stranger, 7), codes.PermissionDenied, path)
	}
	if n := reads.Load(); n != 0 {
		t.Fatalf("an unlisted caller caused %d registry reads, want none", n)
	}
}

// A send needs a lease of the queue's owner too: a listed producer cannot use another customer's lease.
func TestASendUnderAnotherCustomersLeaseIsRefused(t *testing.T) {
	f, bKey, bAccount := readerFixture(t)
	f.leases[8] = bAccount
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("x"))
	wantCode(t, f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, bKey, 8), codes.PermissionDenied, "a send under another lease")
	if err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, bKey, 7); err != nil {
		t.Fatalf("the same send under the owner's lease must be stored: %v", err)
	}
}
