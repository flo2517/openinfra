package tenantobjects

// The granted put (ADR-068 Amendment 2): one observation object written to a storage node under the
// tenant's write grant. The client checks the grant's terms first (CheckWritePut), so a put the node
// would refuse is not sent. The node answers the height at which it first accepted the name.

import (
	"context"
	"errors"
	"fmt"
	"io"

	storagev1 "github.com/openinfra/network/protocol/generated/go/storage/v1"
)

// BlobIDOf is the id of a blob: the tree hash of its LeafSize chunks, as the tenant's objects name
// theirs. A blob shorter than one chunk is named by its leaf hash.
func BlobIDOf(blob []byte) (Hash, error) {
	var leaves []Hash
	for offset := 0; offset < len(blob); offset += LeafSize {
		end := min(offset+LeafSize, len(blob))
		leaves = append(leaves, LeafHash(blob[offset:end]))
	}
	id, ok := root(leaves)
	if !ok {
		return Hash{}, errors.New("tenantobjects: an empty blob has no id")
	}
	return id, nil
}

// putGranted streams one granted blob named name: the header with the grant, then the bytes in
// chunks of at most LeafSize. The node's answer is the height it accepted the name at.
func (n *node) putGranted(ctx context.Context, grant *storagev1.WriteGrant, name string, id Hash, blob []byte) (uint64, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := n.client.PutGrantedBlob(ctx)
	if err != nil {
		return 0, err
	}
	send := func(message *storagev1.PutGrantedBlobRequest) (stopped bool, err error) {
		err = stream.Send(message)
		// On EOF the node has already answered: its status is the error.
		if errors.Is(err, io.EOF) {
			return true, nil
		}
		return false, err
	}
	stopped, err := send(&storagev1.PutGrantedBlobRequest{Part: &storagev1.PutGrantedBlobRequest_Header{
		Header: &storagev1.PutGrantedBlobHeader{Grant: grant, Name: name, BlobId: id[:], SizeBytes: uint64(len(blob))},
	}})
	for offset := 0; !stopped && err == nil && offset < len(blob); offset += LeafSize {
		end := min(offset+LeafSize, len(blob))
		stopped, err = send(&storagev1.PutGrantedBlobRequest{Part: &storagev1.PutGrantedBlobRequest_Data{Data: blob[offset:end]}})
	}
	if err != nil {
		return 0, err
	}
	answer, err := stream.CloseAndRecv()
	if err != nil {
		return 0, err
	}
	return answer.GetAcceptedHeight(), nil
}

// PutGranted writes one observation object, named name, to the node at address under the grant. The
// terms are the grant's (OpenWriteGrant); the day and total bytes are what the tenant has already
// written under it. It returns the finalized height the node first accepted the name at.
func (s *Store) PutGranted(ctx context.Context, address NodeAddress, grant WriteGrant, terms WriteTerms, name string, blob []byte, finalizedHeight, dayBytes, totalBytes uint64) (uint64, error) {
	if err := CheckWritePut(terms, name, uint64(len(blob)), finalizedHeight, dayBytes, totalBytes); err != nil {
		return 0, err
	}
	id, err := BlobIDOf(blob)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, namedCallBound)
	defer cancel()
	n, err := s.namedNode(ctx, address)
	if err != nil {
		return 0, err
	}
	defer n.close()
	accepted, err := n.putGranted(ctx, &storagev1.WriteGrant{Body: grant.Body, PublicKey: grant.PublicKey, Signature: grant.Signature}, name, id, blob)
	if err != nil {
		return 0, fmt.Errorf("granted put of %s: %w", name, err)
	}
	return accepted, nil
}
