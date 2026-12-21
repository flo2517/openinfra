package tenantsnapshot

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/openinfra/network/internal/compositesig"
)

// Domain and context of the manifest signature (ADR-057 §3.3). The domain is
// part of the signed message; the composite context keeps a manifest signature
// from verifying on any other surface (ADR-050 §1).
const (
	domainManifestSig = "openinfra-snapshot-sig-v1\x00"
	manifestContext   = "openinfra-snapshot-manifest-v1"
)

var (
	ErrKeyID       = errors.New("tenantsnapshot: tenant key id does not match the public key")
	ErrManifestSig = errors.New("tenantsnapshot: manifest signature invalid")
)

// SignedMessage is the message the tenant signs (ADR-057 §3.3):
// SHA-256(domain || chain_genesis || snapshot_id || SHA-256(manifest_bytes)).
// manifestBytes is the encoded manifest exactly as stored. Its encoding is not
// fixed in this package, because the protobuf message is gated by ADR-055 G8.
func SignedMessage(chainGenesis, snapshotID [32]byte, manifestBytes []byte) [32]byte {
	mh := sha256.Sum256(manifestBytes)
	h := sha256.New()
	h.Write([]byte(domainManifestSig))
	h.Write(chainGenesis[:])
	h.Write(snapshotID[:])
	h.Write(mh[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// SignManifest signs the manifest with the tenant's composite key.
func SignManifest(key *compositesig.PrivateKey, chainGenesis, snapshotID [32]byte, manifestBytes []byte) ([]byte, error) {
	msg := SignedMessage(chainGenesis, snapshotID, manifestBytes)
	return key.Sign(manifestContext, msg[:])
}

// VerifyManifest checks, in order: the public key is Composite65 (Amendment 1
// §D), tenantKeyID is its short id, and the composite signature (both halves)
// is valid over the signed message. An Ed25519-only or ML-DSA-only signature fails.
//
// Callers must take tenantKeyID from their own anchor (the tenant account of
// the lease or of the on-chain commitment), never from the manifest, and must
// take chainGenesis and snapshotID from one source, which they compare with the
// manifest. A manifest that carries its own key id proves nothing by itself
// (ADR-057 §3.3 step 2 is only meaningful with an anchored key id).
func VerifyManifest(tenantKeyID [32]byte, tenantPub []byte, chainGenesis, snapshotID [32]byte, manifestBytes, sig []byte) error {
	ps, err := compositesig.ParamSetOfPublicKey(tenantPub)
	if err != nil {
		return errors.Join(ErrManifestSig, err)
	}
	if ps != compositesig.Composite65 {
		return fmt.Errorf("%w: parameter set %s", ErrManifestSig, ps)
	}
	if compositesig.ShortID(tenantPub) != tenantKeyID {
		return ErrKeyID
	}
	msg := SignedMessage(chainGenesis, snapshotID, manifestBytes)
	if err := compositesig.Verify(tenantPub, manifestContext, msg[:], sig); err != nil {
		return errors.Join(ErrManifestSig, err)
	}
	return nil
}
