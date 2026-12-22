package tenantsecrets

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
)

// objectIndexDomain derives, from the secrets root, the key that authenticates
// the entries of a tenant's object index (ADR-068 §5).
const objectIndexDomain = "openinfra-object-index-mac-v1\x00"

// ObjectIndexTag authenticates message under a key derived from the root. An
// object key is wrapped to the root's public key, so anyone can make a wrap
// that opens; only the holder of the root can make this tag. It is a MAC, not
// a signature: the tenant is its only verifier.
func (r *Root) ObjectIndexTag(message []byte) ([]byte, error) {
	seed := r.Seed()
	defer clear(seed)
	key, err := hkdf.Key(sha256.New, seed, nil, objectIndexDomain, sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("tenantsecrets: derive the index key: %w", err)
	}
	defer clear(key)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(message)
	return mac.Sum(nil), nil
}
