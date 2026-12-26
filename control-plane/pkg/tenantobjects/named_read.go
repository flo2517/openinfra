package tenantobjects

import (
	"context"
	"errors"
	"fmt"
	"io"
)

// ErrNamedTooLarge is returned before any byte is downloaded when a named object is larger than the
// read limit the caller gives. The limit is checked before the node is asked (SG77).
var ErrNamedTooLarge = errors.New("tenantobjects: the named object is larger than the read limit")

// ReadNamedBlob writes the bytes a node holds for a blob id to sink, as they are stored, with no key: a
// log object is the sealed file the Agent wrote, and the reader opens it with the observation key, not
// with the storage key. The node's leaves are checked against the blob id as they arrive. The size is
// the one the listing gave; at most that many bytes are written.
func (s *Store) ReadNamedBlob(ctx context.Context, address NodeAddress, blobID []byte, size, limit uint64, sink io.Writer) error {
	if len(blobID) != len(Hash{}) {
		return errors.New("tenantobjects: a blob id is 32 bytes")
	}
	if size > limit {
		return fmt.Errorf("%w: %d bytes, limit %d", ErrNamedTooLarge, size, limit)
	}
	n, err := s.namedNode(ctx, address)
	if err != nil {
		return err
	}
	// A node takes few connections of one tenant, so a read of many objects must give each one back.
	defer n.close()
	var id Hash
	copy(id[:], blobID)
	remaining := size
	return n.get(ctx, id, size, func(_, _ uint64, leaf []byte) error {
		take := min(remaining, uint64(len(leaf)))
		remaining -= take
		_, err := sink.Write(leaf[:take])
		return err
	})
}
