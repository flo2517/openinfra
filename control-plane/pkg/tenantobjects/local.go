package tenantobjects

// Plaintext a caller must hold on the tenant's machine before it can put it,
// such as the parts of a multipart upload, is sealed like an object: its own
// random key, wrapped to the secrets root.

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/openinfra/network/internal/tenantsecrets"
)

// Sealed is what opens a piece of sealed local data.
type Sealed struct {
	ObjectID   []byte `json:"object_id"`
	WrappedKey []byte `json:"wrapped_key"`
	// Size is the plaintext size.
	Size uint64 `json:"size"`
}

// SealedSize is how many bytes SealLocal writes for size bytes of plaintext,
// which is at most MaxObjectSize.
func SealedSize(size uint64) uint64 { return blobSize(size) }

// SealLocal reads at most MaxObjectSize bytes from source and writes them to
// sink encrypted.
func SealLocal(root *tenantsecrets.Root, sink io.Writer, source io.Reader) (Sealed, error) {
	var objectID [tenantsecrets.ObjectIDSize]byte
	if _, err := rand.Read(objectID[:]); err != nil {
		return Sealed{}, fmt.Errorf("tenantobjects: %w", err)
	}
	key, err := tenantsecrets.NewDEK()
	if err != nil {
		return Sealed{}, err
	}
	defer key.Zero()
	wrapped, err := root.WrapObjectKey(objectID, key)
	if err != nil {
		return Sealed{}, err
	}
	size, _, err := sealObject(sink, source, key, objectID)
	if err != nil {
		return Sealed{}, err
	}
	return Sealed{ObjectID: objectID[:], WrappedKey: wrapped, Size: size}, nil
}

// OpenLocal writes to sink the plaintext of what SealLocal wrote. Anything
// changed or cut short is refused with ErrCorrupt, after the verified chunks
// before it have been written.
func OpenLocal(root *tenantsecrets.Root, sink io.Writer, source io.Reader, sealed Sealed) error {
	if len(sealed.ObjectID) != tenantsecrets.ObjectIDSize || sealed.Size > MaxObjectSize {
		return ErrCorrupt
	}
	objectID := [tenantsecrets.ObjectIDSize]byte(sealed.ObjectID)
	key, err := root.UnwrapObjectKey(objectID, sealed.WrappedKey)
	if err != nil {
		return err
	}
	defer key.Zero()
	aead, aad, err := chunkAEAD(key, objectID)
	if err != nil {
		return err
	}
	total := blobSize(sealed.Size)
	count := (total + LeafSize - 1) / LeafSize
	chunk := make([]byte, LeafSize)
	remaining := sealed.Size
	for index := uint64(0); index < count; index++ {
		length := min(uint64(LeafSize), total-index*LeafSize)
		if _, err := io.ReadFull(source, chunk[:length]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return ErrCorrupt
			}
			return fmt.Errorf("tenantobjects: read the sealed data: %w", err)
		}
		plain, err := openChunk(aead, aad, chunk[:length], index, count)
		if err != nil {
			return err
		}
		take := min(remaining, uint64(len(plain)))
		remaining -= take
		_, err = sink.Write(plain[:take])
		clear(plain)
		if err != nil {
			return err
		}
	}
	return nil
}
