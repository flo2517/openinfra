package tenantobjects

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"strings"
	"testing"

	storagev1 "github.com/openinfra/network/protocol/generated/go/storage/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// PutGrantedBlob accepts a granted blob when its id is the id of its bytes, and answers the height
// it accepted the name at.
func (n *fakeNode) PutGrantedBlob(stream storagev1.StorageNodeService_PutGrantedBlobServer) error {
	var header *storagev1.PutGrantedBlobHeader
	var data []byte
	for {
		message, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if h := message.GetHeader(); h != nil {
			header = h
		}
		data = append(data, message.GetData()...)
	}
	if header == nil || uint64(len(data)) != header.SizeBytes || idOf(data) != Hash(header.BlobId) {
		return status.Error(codes.InvalidArgument, "bad granted upload")
	}
	n.mu.Lock()
	n.blobs[Hash(header.BlobId)] = data
	if n.names == nil {
		n.names = map[string]Hash{}
	}
	n.names[header.Name] = Hash(header.BlobId)
	n.mu.Unlock()
	return stream.SendAndClose(&storagev1.PutGrantedBlobResponse{
		BlobId: header.BlobId, SizeBytes: header.SizeBytes, AcceptedHeight: 42,
	})
}

// A granted put is checked against the grant's terms, streamed under the name, and answered with
// the height the node accepted it at. A put outside the grant is never sent.
func TestGrantedPutWritesUnderItsNameAndReturnsTheHeight(t *testing.T) {
	node := startNode(t, 1)
	node.names = map[string]Hash{}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(Config{Key: key, Keys: namedNodeKeys{node}})
	if err != nil {
		t.Fatal(err)
	}
	terms := writeTerms()
	grant := WriteGrant{Body: []byte("body"), PublicKey: []byte("pk"), Signature: []byte("sig")}
	name := "observation/42/stdout/" + strings.Repeat("0", 32) + "/00000000000000000000.sealed"
	blob := []byte("a sealed observation batch")

	accepted, err := store.PutGranted(context.Background(), node.address, grant, terms, name, blob, 4_000, 0, 0)
	if err != nil {
		t.Fatalf("granted put: %v", err)
	}
	if accepted != 42 {
		t.Fatalf("accepted at %d, want 42", accepted)
	}
	id, err := BlobIDOf(blob)
	if err != nil {
		t.Fatal(err)
	}
	if node.names[name] != id || string(node.blobs[id]) != string(blob) {
		t.Fatal("the node did not hold the blob under the name")
	}
	if _, err := store.PutGranted(context.Background(), node.address, grant, terms, "observation/43/stdout/x/y.sealed", blob, 4_000, 0, 0); err == nil {
		t.Fatal("a put for another lease was sent")
	}
}
