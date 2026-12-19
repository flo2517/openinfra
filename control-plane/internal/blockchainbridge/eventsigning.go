package blockchainbridge

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"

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
// key EnsureActive/EnsureLeaseActive/EnsureLeaseCompleted already use to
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
// Ed25519 key plus a 32-byte ML-DSA seed stored at seedPath (mode 0600). A
// missing file is created with fresh randomness and never overwritten; a
// wrong-sized one is an error, not a silent regeneration.
func (r *Registrar) LoadCompositeIdentity(seedPath string) error {
	seed, err := os.ReadFile(seedPath)
	if errors.Is(err, os.ErrNotExist) {
		fresh := make([]byte, 32)
		if _, err := rand.Read(fresh); err != nil {
			return fmt.Errorf("generate ML-DSA seed: %w", err)
		}
		file, openErr := os.OpenFile(seedPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if openErr != nil {
			return fmt.Errorf("create ML-DSA seed file: %w", openErr)
		}
		_, writeErr := file.Write(fresh)
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil {
			return fmt.Errorf("write ML-DSA seed file: %w", errors.Join(writeErr, closeErr))
		}
		seed = fresh
	} else if err != nil {
		return fmt.Errorf("read ML-DSA seed file: %w", err)
	}
	if len(seed) != 32 {
		return fmt.Errorf("ML-DSA seed file must be exactly 32 bytes, got %d", len(seed))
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
