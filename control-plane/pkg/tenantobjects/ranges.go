package tenantobjects

// A byte range is read leaf by leaf with ChallengeBlob. Each leaf comes with
// the path that ties it to the blob id the index names, and holds exactly one
// sealed chunk, so nothing outside the range has to be fetched to trust it.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/openinfra/network/internal/tenantsecrets"
)

var (
	// ErrObjectChanged refuses a read of an object replaced since Stat.
	ErrObjectChanged = errors.New("tenantobjects: the object was replaced")
	// ErrRange refuses a range that is not inside the object.
	ErrRange = errors.New("tenantobjects: the range is not inside the object")
)

// sinkError is a failure to write what a node served: no other node would help.
type sinkError struct{ err error }

func (e sinkError) Error() string { return "write the output: " + e.err.Error() }

func (e sinkError) Unwrap() error { return e.err }

// GetRange writes to sink the length bytes of an object that start at offset.
// object is what Stat returned. Every byte written has been verified; a holder
// that fails is replaced by the next one from where it stopped, and what the
// failed ones did wrong is returned.
func (s *Store) GetRange(ctx context.Context, object Object, offset, length uint64, sink io.Writer) ([]NodeFailure, error) {
	if s.root == nil || s.dialer == nil {
		return nil, errors.New("tenantobjects: get needs the secrets root and the storage key")
	}
	e, err := s.entry(object.Name)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(object.Version, e.version()) {
		return nil, ErrObjectChanged
	}
	if length == 0 || offset >= e.Size || length > e.Size-offset {
		return nil, ErrRange
	}
	key, err := s.root.UnwrapObjectKey([tenantsecrets.ObjectIDSize]byte(e.ObjectID), e.WrappedKey)
	if err != nil {
		return nil, err
	}
	defer key.Zero()

	var failed []NodeFailure
	at, end := offset, offset+length
	for i, holder := range e.Holders {
		copyKey, keyErr := e.copyKey(key, i)
		if keyErr != nil {
			return failed, keyErr
		}
		at, err = s.downloadRange(ctx, holder, e, e.blobID(i), copyKey, at, end, sink)
		copyKey.Zero()
		if err == nil {
			return failed, nil
		}
		var local sinkError
		if errors.As(err, &local) {
			return failed, fmt.Errorf("tenantobjects: %w", err)
		}
		failed = append(failed, NodeFailure{Node: holder, Err: err})
	}
	return failed, fmt.Errorf("%w: %w", ErrUnavailable, failures(failed))
}

// downloadRange writes the plaintext from at to end of one holder's copy, and
// returns how far it got.
func (s *Store) downloadRange(ctx context.Context, holder string, e entry, id Hash, key tenantsecrets.DEK,
	at, end uint64, sink io.Writer) (uint64, error) {
	address, err := ParseNodeAddress(holder)
	if err != nil {
		return at, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.bound(blobSize(e.Size)))
	defer cancel()
	n, err := s.dialer.dial(ctx, address)
	if err != nil {
		return at, err
	}
	defer n.close()
	aead, aad, err := chunkAEAD(key, [tenantsecrets.ObjectIDSize]byte(e.ObjectID))
	if err != nil {
		return at, err
	}
	count := (blobSize(e.Size) + LeafSize - 1) / LeafSize
	for at < end {
		index := at / plainChunk
		leaf, err := n.leaf(ctx, id, index, count)
		if err != nil {
			return at, err
		}
		plain, err := openChunk(aead, aad, leaf, index, count)
		if err != nil {
			return at, err
		}
		from, to := at-index*plainChunk, min(end-index*plainChunk, uint64(len(plain)))
		if from >= to {
			return at, ErrCorrupt
		}
		_, err = sink.Write(plain[from:to])
		clear(plain)
		if err != nil {
			return at, sinkError{err}
		}
		at = index*plainChunk + to
	}
	return at, nil
}
