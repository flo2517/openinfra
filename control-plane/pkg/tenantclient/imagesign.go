package tenantclient

// ADR-052 §4 tenant signing (issue #345, Stage 1 producer side). The tenant is
// the only signer (ADR-052 Decision Q3) and uses the composite Ed25519 +
// ML-DSA-65 key (Decision Q7). The key lives in its own 0600 file, separate
// from the wallet seed, so a leaked wallet cannot forge image signatures
// (chosen by Florian on the decision card).
//
// The signed payload matches agent-core's image_signature module byte for
// byte:
//
//	image_digest (32 raw bytes) ‖ signer_id (32 bytes) ‖ scheme_id (1 byte)
//
// signed under the context imageSignatureContext. The composite layer adds
// its own domain prefix (ADR-050 §1).

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/openinfra/network/internal/compositesig"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
)

// imageSignatureContext is agent-core::image_signature::IMAGE_SIGNATURE_CONTEXT.
const imageSignatureContext = "openinfra-image-signature-v1"

// ErrImageSigningKey is returned for a signing key that is not a composite
// Ed25519 + ML-DSA-65 key, which ADR-052 Q7 requires for publishers.
var ErrImageSigningKey = errors.New("tenantclient: the image signing key must be a composite Ed25519 + ML-DSA-65 key")

// CreateImageSigningKey writes a new composite signing key to path (mode 0600)
// and returns its public key. It refuses an existing path rather than replace
// a key a tenant may already have published.
func CreateImageSigningKey(path string) ([]byte, error) {
	if _, err := os.Lstat(path); err == nil {
		return nil, fmt.Errorf("tenantclient: %s already exists; refusing to replace an image signing key", path)
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("tenantclient: stat %s: %w", path, err)
	}
	key, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		return nil, err
	}
	if err := compositesig.CreateCompositeSeedFile(path, key.Seed()); err != nil {
		return nil, err
	}
	// Read back what is on disk, so the public key returned is the one a
	// later LoadImageSigningKey will use.
	stored, err := LoadImageSigningKey(path)
	if err != nil {
		return nil, err
	}
	return stored.PublicKey(), nil
}

// LoadImageSigningKey reads a composite signing key written by
// CreateImageSigningKey. The file must pass compositesig's mode and size
// checks.
func LoadImageSigningKey(path string) (*compositesig.PrivateKey, error) {
	seed, err := compositesig.ReadCompositeSeedFile(path)
	if err != nil {
		return nil, err
	}
	return compositesig.NewPrivateKey(compositesig.Composite65, seed)
}

// SignImageDigest signs an image reference's digest (`name@sha256:<hex>`) with
// the tenant's key and returns the signature as carried in DeployRequest. It
// verifies its own signature before returning, so a broken key cannot
// produce a spec the Agent would refuse.
func SignImageDigest(key *compositesig.PrivateKey, image string) (*agentv1.ImageSignature, error) {
	if key == nil || key.ParamSet() != compositesig.Composite65 {
		return nil, ErrImageSigningKey
	}
	digest, err := imageDigestRaw(image)
	if err != nil {
		return nil, err
	}
	publicKey := key.PublicKey()
	signerID := compositesig.ShortID(publicKey)
	message := make([]byte, 0, 32+32+1)
	message = append(message, digest...)
	message = append(message, signerID[:]...)
	message = append(message, byte(key.ParamSet()))
	signature, err := key.Sign(imageSignatureContext, message)
	if err != nil {
		return nil, fmt.Errorf("tenantclient: sign image digest: %w", err)
	}
	if err := compositesig.Verify(publicKey, imageSignatureContext, message, signature); err != nil {
		return nil, fmt.Errorf("tenantclient: the image signature does not verify under its own key: %w", err)
	}
	return &agentv1.ImageSignature{PublisherPublicKey: publicKey, Signature: signature}, nil
}

// imageDigestRaw returns the 32 raw bytes of the `sha256:<hex>` digest that
// pins image. Anything that is not a digest-pinned reference is refused.
func imageDigestRaw(image string) ([]byte, error) {
	_, digest, ok := strings.Cut(image, "@sha256:")
	if !ok || len(digest) != 64 {
		return nil, fmt.Errorf("tenantclient: the image must be pinned as name@sha256:<64 lowercase hex>, got %q", image)
	}
	raw, err := hex.DecodeString(digest)
	if err != nil || strings.ToLower(digest) != digest {
		return nil, fmt.Errorf("tenantclient: the image digest must be 64 lowercase hex characters, got %q", image)
	}
	return raw, nil
}
