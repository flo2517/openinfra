package queuenode

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/pkg/tenantclient"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
	"google.golang.org/grpc/codes"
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
