package tenantsnapshot

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

// ReturnIdentity is what a returned pass is sealed to (ADR-057 Amendment 8): the chain, the lease,
// the snapshot and the order's sequence. A sealed return opens only for the identity it was sealed to.
type ReturnIdentity struct {
	ChainGenesis  [32]byte
	LeaseID       uint64
	SnapshotID    [32]byte
	OrderSequence uint64
}

// ErrReturnSeal is returned when a returned pass's sealed bytes do not open under the snapshot's key.
var ErrReturnSeal = errors.New("tenantsnapshot: the sealed return does not open")

const (
	returnSealInfo  = "openinfra-snapshot-manifest-seal-v1"
	returnNonceLen  = 12
	returnTagLen    = 16
	returnLenPrefix = 8
)

// returnBuckets are the padding classes of a sealed manifest, in bytes of plaintext (ADR-057 Amendment 8).
var returnBuckets = [...]uint32{
	4 << 10, 16 << 10, 64 << 10, 256 << 10, 1 << 20, 4 << 20, 16 << 20, 64 << 20,
}

// OpenReturn opens the sealed manifest of a returned pass, as the tenant's client does: the hash of the
// sealed bytes is checked, the bytes are opened under the key derived from the snapshot's DEK and the
// identity, and the padding must be the smallest bucket that holds the manifest, with zeros after it.
// It returns the manifest. The record's signature is the caller's to check, under the provider's
// present key, before the sealed bytes are trusted.
func OpenReturn(dek [32]byte, id ReturnIdentity, bucket uint32, sealedHash [32]byte, sealed []byte) ([]byte, error) {
	if !isReturnBucket(bucket) {
		return nil, ErrReturnSeal
	}
	if sha256.Sum256(sealed) != sealedHash {
		return nil, ErrReturnSeal
	}
	if len(sealed) != returnNonceLen+int(bucket)+returnTagLen {
		return nil, ErrReturnSeal
	}
	info := make([]byte, 0, len(returnSealInfo)+64)
	info = append(info, returnSealInfo...)
	info = append(info, id.ChainGenesis[:]...)
	info = append(info, id.SnapshotID[:]...)
	key, err := hkdf.Key(sha256.New, dek[:], nil, string(info), chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	ad := make([]byte, 0, 8+32+8)
	ad = binary.LittleEndian.AppendUint64(ad, id.LeaseID)
	ad = append(ad, id.SnapshotID[:]...)
	ad = binary.LittleEndian.AppendUint64(ad, id.OrderSequence)
	plain, err := aead.Open(nil, sealed[:returnNonceLen], sealed[returnNonceLen:], ad)
	if err != nil {
		return nil, ErrReturnSeal
	}
	return unpadReturn(plain, bucket)
}

func isReturnBucket(bucket uint32) bool {
	for _, b := range returnBuckets {
		if b == bucket {
			return true
		}
	}
	return false
}

// unpadReturn returns the manifest in plain: its length prefix, then the manifest, then zeros up to the
// bucket. The bucket must be the smallest one that holds the manifest.
func unpadReturn(plain []byte, bucket uint32) ([]byte, error) {
	if len(plain) != int(bucket) || len(plain) < returnLenPrefix {
		return nil, ErrReturnSeal
	}
	n := binary.LittleEndian.Uint64(plain[:returnLenPrefix])
	if n > uint64(len(plain)-returnLenPrefix) {
		return nil, ErrReturnSeal
	}
	smallest, ok := smallestReturnBucket(n)
	if !ok || smallest != bucket {
		return nil, ErrReturnSeal
	}
	end := returnLenPrefix + int(n)
	for _, b := range plain[end:] {
		if b != 0 {
			return nil, ErrReturnSeal
		}
	}
	return append([]byte(nil), plain[returnLenPrefix:end]...), nil
}

// smallestReturnBucket is the smallest bucket that holds a manifest of n bytes with its length prefix.
func smallestReturnBucket(n uint64) (uint32, bool) {
	need := n + returnLenPrefix
	for _, b := range returnBuckets {
		if need <= uint64(b) {
			return b, true
		}
	}
	return 0, false
}
