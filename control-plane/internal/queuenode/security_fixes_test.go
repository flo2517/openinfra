package queuenode

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/openinfra/network/internal/callerauth"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
)

// signedWithExpiry is signed() with an explicit expiry, for the lifetime ceiling.
func (f *fixture) signedWithExpiry(t *testing.T, path string, msg proto.Message, signer ed25519.PrivateKey, lease, expiresAt uint64) error {
	t.Helper()
	body, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	nonce := [callerauth.NonceLen]byte{byte(lease), 2}
	req, err := callerauth.Sign(signer, f.genesis, f.provider, path, lease, nonce, expiresAt, frameOf(body))
	if err != nil {
		t.Fatal(err)
	}
	return f.send(t, path, req, body, &queuev1.AppendResponse{})
}

// Q2: a request that lives longer than the Agent's 300 s ceiling is refused,
// even while it is still valid.
func TestQ2RequestLongerThanCeilingRefused(t *testing.T) {
	f := newFixture(t)
	ap := &queuev1.AppendRequest{QueueId: f.queueID, Sequence: 1}
	tooLong := uint64(f.now.Unix()) + maxRequestLifetimeSeconds + 1
	err := f.signedWithExpiry(t, PathAppend, ap, f.caller, 7, tooLong)
	wantCode(t, err, codes.PermissionDenied, "request lifetime above the ceiling")
}

// Q3: a stranger's Receive is refused before its replay record is written, so
// the replay log does not grow.
func TestQ3StrangerRefusedBeforeReplayRecord(t *testing.T) {
	f := newFixture(t)
	e := f.appendOK(t, 1, [32]byte{}, []byte("ct"))
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	before := dirBytes(t, f.replay)
	rr := &queuev1.ReceiveRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], VisibilityBlocks: 10, MaxReceives: 3}
	err := f.signed(t, PathReceive, rr, &queuev1.ReceiveResponse{}, stranger, 7)
	wantCode(t, err, codes.PermissionDenied, "stranger receive")
	if after := dirBytes(t, f.replay); after != before {
		t.Fatalf("replay log grew from %d to %d bytes on a refused request", before, after)
	}
}

// Append needs a lease the caller holds, until the queue registry exists.
func TestAppendWithoutLeaseRefused(t *testing.T) {
	f := newFixture(t)
	ap := &queuev1.AppendRequest{QueueId: f.queueID, Sequence: 1}
	err := f.signed(t, PathAppend, ap, &queuev1.AppendResponse{}, f.caller, 99)
	wantCode(t, err, codes.PermissionDenied, "append under an unknown lease")
}

func dirBytes(t *testing.T, dir string) int64 {
	t.Helper()
	var total int64
	err := filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return total
}
