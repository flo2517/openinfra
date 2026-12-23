package tenantsecrets

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
)

// The derivations of ADR-074. Each has its own domain, so none of the values
// tells anything about another or about the root.
const (
	bucketIDDomain         = "openinfra-bucket-id-v1\x00"
	bucketManifestDomain   = "openinfra-bucket-manifest-key-v1\x00"
	storageClientKeyDomain = "openinfra-storage-client-key-v1\x00"
)

func (r *Root) derive(info string) ([]byte, error) {
	seed := r.Seed()
	defer clear(seed)
	key, err := hkdf.Key(sha256.New, seed, nil, info, sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("tenantsecrets: derive: %w", err)
	}
	return key, nil
}

// BucketID is what names a bucket on chain: only the holder of the root can
// tell which name it stands for.
func (r *Root) BucketID(name string) ([32]byte, error) {
	var id [32]byte
	key, err := r.derive(bucketIDDomain)
	if err != nil {
		return id, err
	}
	defer clear(key)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(name))
	copy(id[:], mac.Sum(nil))
	return id, nil
}

// ManifestKey is the data key of one publication of a bucket's manifest. It is
// derived, so that the root alone opens the manifest and no wrapped key has to
// be kept anywhere. manifestID is fresh at every publication.
func (r *Root) ManifestKey(bucketID [32]byte, manifestID [ObjectIDSize]byte) (DEK, error) {
	var key DEK
	info := bucketManifestDomain + string(bucketID[:]) + string(manifestID[:])
	derived, err := r.derive(info)
	if err != nil {
		return key, err
	}
	defer clear(derived)
	copy(key[:], derived)
	return key, nil
}

// StorageClientSeed is the Ed25519 seed of the storage client key that goes
// with this root (ADR-074 §6), so that recovering the root recovers the key
// the nodes know. The derivation is one-way.
func (r *Root) StorageClientSeed() ([]byte, error) {
	return r.derive(storageClientKeyDomain)
}
