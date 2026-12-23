package tenantobjects

import (
	"bufio"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/openinfra/network/internal/tenantsecrets"
)

// The object format of ADR-068 §4: the plaintext, padded with zeros to a size
// class, is cut into chunks that are each sealed into one leaf of the blob.
// There is no header: everything needed to open a blob is in the index.
const (
	// MaxObjectSize is the largest plaintext accepted.
	MaxObjectSize = 256 << 20
	// minPadded is the smallest size class.
	minPadded = 64 << 10

	tagSize = chacha20poly1305.Overhead
	// plainChunk is the plaintext of one leaf.
	plainChunk = LeafSize - tagSize

	chunkAADDomain = "openinfra-object-chunk-v1\x00"
)

var (
	// ErrObjectTooLarge refuses a plaintext above MaxObjectSize.
	ErrObjectTooLarge = errors.New("tenantobjects: the object is above the 256 MiB limit")
	// ErrCorrupt refuses a blob that is not what the index names.
	ErrCorrupt = errors.New("tenantobjects: the data does not match the object")
)

// paddedSize is the next power of two at or above size, at least 64 KiB. size
// is at most MaxObjectSize, itself a power of two.
func paddedSize(size uint64) uint64 {
	padded := uint64(minPadded)
	for padded < size {
		padded <<= 1
	}
	return padded
}

func chunkCount(padded uint64) uint64 {
	return (padded + plainChunk - 1) / plainChunk
}

// blobSize is the size of the blob of a plaintext of size bytes.
func blobSize(size uint64) uint64 {
	padded := paddedSize(size)
	return padded + chunkCount(padded)*tagSize
}

// isBlobSize reports whether size is that of a blob this format can produce.
func isBlobSize(size uint64) bool {
	for padded := uint64(minPadded); padded <= MaxObjectSize; padded <<= 1 {
		if size == blobSize(padded) {
			return true
		}
	}
	return false
}

// chunkNonce is the chunk counter on 11 bytes, big endian, then a byte that
// marks the last chunk. A data key seals one object, so no nonce repeats under
// a key, and a truncated blob does not open.
func chunkNonce(index uint64, last bool) []byte {
	nonce := make([]byte, chacha20poly1305.NonceSize)
	binary.BigEndian.PutUint64(nonce[3:11], index)
	if last {
		nonce[11] = 1
	}
	return nonce
}

func chunkAEAD(key tenantsecrets.DEK, objectID [tenantsecrets.ObjectIDSize]byte) (cipher.AEAD, []byte, error) {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, nil, fmt.Errorf("tenantobjects: %w", err)
	}
	return aead, append([]byte(chunkAADDomain), objectID[:]...), nil
}

// sealObject reads the plaintext from source, writes its blob to sink and
// returns the plaintext size and the leaf hashes. It holds one chunk in memory.
func sealObject(sink io.Writer, source io.Reader, key tenantsecrets.DEK,
	objectID [tenantsecrets.ObjectIDSize]byte) (size uint64, leaves []Hash, err error) {
	aead, aad, err := chunkAEAD(key, objectID)
	if err != nil {
		return 0, nil, err
	}
	chunk := make([]byte, plainChunk)
	defer clear(chunk)
	// Peek tells the last chunk apart even when the source ends exactly on a
	// chunk boundary.
	buffered := bufio.NewReader(source)
	var (
		ended   bool
		padding uint64
	)
	for index := uint64(0); ; index++ {
		filled := 0
		if !ended {
			n, readErr := fill(buffered, chunk)
			if readErr != nil {
				return 0, nil, fmt.Errorf("tenantobjects: read the object: %w", readErr)
			}
			filled = n
			size += uint64(n)
			if size > MaxObjectSize {
				return 0, nil, ErrObjectTooLarge
			}
			switch _, peekErr := buffered.Peek(1); {
			case errors.Is(peekErr, io.EOF):
				ended = true
				padding = paddedSize(size) - size
			case peekErr != nil:
				return 0, nil, fmt.Errorf("tenantobjects: read the object: %w", peekErr)
			}
		}
		if ended {
			take := min(uint64(plainChunk-filled), padding)
			clear(chunk[filled : filled+int(take)])
			filled += int(take)
			padding -= take
		}
		last := ended && padding == 0
		sealed := aead.Seal(nil, chunkNonce(index, last), chunk[:filled], aad)
		leaves = append(leaves, LeafHash(sealed))
		if _, err := sink.Write(sealed); err != nil {
			return 0, nil, fmt.Errorf("tenantobjects: write the blob: %w", err)
		}
		if last {
			return size, leaves, nil
		}
	}
}

// fill reads until chunk is full or source ends. Only io.EOF is an end: a
// source cut short (io.ErrUnexpectedEOF) is an error, which io.ReadFull would
// not let the caller tell apart from a short last chunk.
func fill(source io.Reader, chunk []byte) (filled int, err error) {
	for filled < len(chunk) && err == nil {
		var n int
		n, err = source.Read(chunk[filled:])
		filled += n
	}
	if err == io.EOF {
		return filled, nil
	}
	return filled, err
}

// openChunk opens leaf index of a blob of count leaves.
func openChunk(aead cipher.AEAD, aad, leaf []byte, index, count uint64) ([]byte, error) {
	plain, err := aead.Open(nil, chunkNonce(index, index == count-1), leaf, aad)
	if err != nil {
		return nil, ErrCorrupt
	}
	return plain, nil
}
