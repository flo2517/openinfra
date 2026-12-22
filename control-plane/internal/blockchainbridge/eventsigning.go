package blockchainbridge

import (
	"crypto/ed25519"
	"errors"

	"github.com/openinfra/network/internal/compositesig"
)

// PublicKey implements eventlog.Signer -- an alias for Account(), so
// internal/eventlog can depend on a small local interface (see its Signer
// doc comment) instead of importing this package.
func (r *Registrar) PublicKey() [ed25519.PublicKeySize]byte {
	return r.account
}

// Sign implements eventlog.Signer: a raw Ed25519 signature over payload
// using this Registrar's existing bridge-account private key -- the exact
// key EnsureActive/EnsureLeaseCreated/EnsureLeaseCompleted already use to
// sign every on-chain extrinsic this Control Plane submits (registrar.go,
// "Substrate signer key must use Ed25519"). ADR-039 §3 reuses this key
// for Control-Plane-originated event_log entries specifically so no new
// key type or enrollment ceremony is introduced: this is a raw Ed25519
// signature over payload directly (not the SCALE-encoded extrinsic
// envelope signCall builds for a chain submission) -- an event_log entry
// is never itself submitted as a chain extrinsic, so it has no SCALE
// payload, era, nonce, or runtime-version binding to include.
func (r *Registrar) Sign(payload []byte) [ed25519.SignatureSize]byte {
	var signature [ed25519.SignatureSize]byte
	copy(signature[:], ed25519.Sign(r.privateKey, payload))
	return signature
}

// SetCompositeIdentity gives the Registrar its ADR-050 composite identity for
// event-log signing (eventlog.CompositeSigner). The composite key's Ed25519
// half must be this Registrar's own bridge-account key, so the on-chain
// account and the event-log signer identity never diverge.
func (r *Registrar) SetCompositeIdentity(key *compositesig.PrivateKey) error {
	if key == nil {
		r.composite = nil
		return nil
	}
	if string(key.PublicKey()[:ed25519.PublicKeySize]) != string(r.account[:]) {
		return errors.New("composite identity must be built on the bridge-account Ed25519 key")
	}
	r.composite = key
	return nil
}

// LoadCompositeIdentity builds the composite identity from the bridge-account
// Ed25519 key plus a 32-byte ML-DSA seed stored at seedPath.
//
//   - A missing file is created with fresh randomness, mode 0600, and never
//     overwritten: it is written to a temporary file, fsynced, and hard-linked
//     into place (which fails if seedPath appeared meanwhile), then the
//     directory is fsynced, so a crash can leave no short or empty seed file.
//   - An existing file is refused unless it is exactly 32 bytes and has no group
//     or other permission bits (like ssh refusing a world-readable private key):
//     the seed is as sensitive as the bridge key, so a loosely protected one is
//     treated as already disclosed rather than used.
func (r *Registrar) LoadCompositeIdentity(seedPath string) error {
	seed, err := compositesig.LoadOrCreateSeedFile(seedPath)
	if err != nil {
		return err
	}
	key, err := compositesig.NewPrivateKey(compositesig.Composite65, append(append([]byte(nil), r.privateKey.Seed()...), seed...))
	if err != nil {
		return err
	}
	return r.SetCompositeIdentity(key)
}

// CompositePublicKey implements eventlog.CompositeSigner: nil when the
// Registrar has no composite identity (event-log entries stay legacy).
func (r *Registrar) CompositePublicKey() []byte {
	if r.composite == nil {
		return nil
	}
	return r.composite.PublicKey()
}

// SignComposite implements eventlog.CompositeSigner under the event-log
// composite context.
func (r *Registrar) SignComposite(payload []byte) ([]byte, error) {
	if r.composite == nil {
		return nil, errors.New("no composite identity configured")
	}
	return r.composite.Sign(eventlogCompositeContext, payload)
}

// eventlogCompositeContext equals eventlog.CompositeContext; duplicated as a
// literal because internal/eventlog deliberately does not import this package
// (a test pins the two together).
const eventlogCompositeContext = "openinfra/eventlog/v1"
