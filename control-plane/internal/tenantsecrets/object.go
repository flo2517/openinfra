package tenantsecrets

import (
	"fmt"

	"github.com/openinfra/network/internal/hybridkem"
)

// ObjectWrapInfoDomain is ADR-068 §4's HPKE info domain, NUL included, for
// wrapping an object's data key to the tenant secrets root. It keeps an object
// key and a secret key apart: neither opens as the other.
const ObjectWrapInfoDomain = "openinfra-object-wrap-v1\x00"

// ObjectIDSize is the size of an object id.
const ObjectIDSize = 16

func objectWrapInfo(objectID [ObjectIDSize]byte) []byte {
	return append([]byte(ObjectWrapInfoDomain), objectID[:]...)
}

// WrapObjectKey seals an object's data key to the root's public key, bound to
// the object id.
func (r *Root) WrapObjectKey(objectID [ObjectIDSize]byte, key DEK) ([]byte, error) {
	wrapped, err := hybridkem.Seal(r.PublicKey(), objectWrapInfo(objectID), key[:])
	if err != nil {
		return nil, fmt.Errorf("tenantsecrets: wrap the object key: %w", err)
	}
	return wrapped, nil
}

// UnwrapObjectKey opens a wrapped object key. It fails on any tampering, a
// different root or a different object id.
func (r *Root) UnwrapObjectKey(objectID [ObjectIDSize]byte, wrapped []byte) (DEK, error) {
	plain, err := hybridkem.Open(r.sk, objectWrapInfo(objectID), wrapped)
	if err != nil {
		return DEK{}, fmt.Errorf("tenantsecrets: unwrap the object key: %w", err)
	}
	defer clear(plain)
	if len(plain) != DEKSize {
		return DEK{}, fmt.Errorf("tenantsecrets: unwrap the object key: unexpected length %d", len(plain))
	}
	var key DEK
	copy(key[:], plain)
	return key, nil
}
