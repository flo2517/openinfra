package tenantsecrets

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/openinfra/network/internal/hybridkem"
)

// DEKSize is the secret data key size: 256 bits.
const DEKSize = chacha20poly1305.KeySize // 32

// WrapInfoDomain is ADR-051 §2's DEK-wrap HPKE info domain, NUL included.
// The info the wrap uses is this domain followed by the 32-byte secret id and
// the version as a u64 little-endian, so a wrapped DEK cannot be moved to
// another secret or version (ADR-051 specifies the domain; binding the secret
// id and version is a strict tightening of it).
const WrapInfoDomain = "openinfra-secret-wrap-v1\x00"

// valueAADDomain is the AEAD associated-data domain for a sealed value.
const valueAADDomain = "openinfra-secret-value-v1\x00"

// ErrOpenValue is returned when a sealed value does not open (wrong DEK,
// tampering, or a different secret id or version).
var ErrOpenValue = errors.New("tenantsecrets: secret value does not open")

// DEK is a random 256-bit secret data key for one secret version.
type DEK [DEKSize]byte

// NewDEK returns a fresh random DEK.
func NewDEK() (DEK, error) {
	var d DEK
	if _, err := rand.Read(d[:]); err != nil {
		return DEK{}, fmt.Errorf("tenantsecrets: generate a data key: %w", err)
	}
	return d, nil
}

// Zero clears the key material.
func (d *DEK) Zero() { clear(d[:]) }

// WrapInfo returns the HPKE info of a DEK wrap for (secretID, version).
func WrapInfo(secretID [32]byte, version uint64) []byte {
	out := make([]byte, 0, len(WrapInfoDomain)+40)
	out = append(out, WrapInfoDomain...)
	out = append(out, secretID[:]...)
	var v [8]byte
	binary.LittleEndian.PutUint64(v[:], version)
	return append(out, v[:]...)
}

// WrapDEK seals dek to the TSR public key with HPKE X-Wing, bound to the
// secret id and version. The result is safe to store in tenant-side history
// and in backups.
func (r *Root) WrapDEK(secretID [32]byte, version uint64, dek DEK) ([]byte, error) {
	wrapped, err := hybridkem.Seal(r.PublicKey(), WrapInfo(secretID, version), dek[:])
	if err != nil {
		return nil, fmt.Errorf("tenantsecrets: wrap the data key: %w", err)
	}
	return wrapped, nil
}

// UnwrapDEK opens a wrapped DEK. It fails on any tampering, a different root,
// or a different secret id or version.
func (r *Root) UnwrapDEK(secretID [32]byte, version uint64, wrapped []byte) (DEK, error) {
	plain, err := hybridkem.Open(r.sk, WrapInfo(secretID, version), wrapped)
	if err != nil {
		return DEK{}, fmt.Errorf("tenantsecrets: unwrap the data key: %w", err)
	}
	defer clear(plain)
	if len(plain) != DEKSize {
		return DEK{}, fmt.Errorf("tenantsecrets: unwrap the data key: unexpected length %d", len(plain))
	}
	var d DEK
	copy(d[:], plain)
	return d, nil
}

func valueAAD(secretID [32]byte, version uint64) []byte {
	out := make([]byte, 0, len(valueAADDomain)+40)
	out = append(out, valueAADDomain...)
	out = append(out, secretID[:]...)
	var v [8]byte
	binary.LittleEndian.PutUint64(v[:], version)
	return append(out, v[:]...)
}

// SealValue encrypts a secret value under its DEK with ChaCha20-Poly1305. The
// 12-byte random nonce is prepended to the output. Each DEK seals exactly one
// secret version, so a random nonce under a single-use key is safe. The secret
// id and version are authenticated.
func SealValue(dek DEK, secretID [32]byte, version uint64, value []byte) ([]byte, error) {
	if len(value) > MaxSecretBytes {
		return nil, fmt.Errorf("%w: %d bytes (maximum %d)", ErrSecretTooLarge, len(value), MaxSecretBytes)
	}
	aead, err := chacha20poly1305.New(dek[:])
	if err != nil {
		return nil, fmt.Errorf("tenantsecrets: seal the value: %w", err)
	}
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(value)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("tenantsecrets: seal the value: %w", err)
	}
	return aead.Seal(nonce, nonce, value, valueAAD(secretID, version)), nil
}

// OpenValue decrypts a value sealed by SealValue.
func OpenValue(dek DEK, secretID [32]byte, version uint64, sealed []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(dek[:])
	if err != nil {
		return nil, fmt.Errorf("tenantsecrets: open the value: %w", err)
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return nil, ErrOpenValue
	}
	plain, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], valueAAD(secretID, version))
	if err != nil {
		return nil, ErrOpenValue
	}
	return plain, nil
}

// WrapBytes seals plain to the TSR public key under the caller's HPKE info. It
// is for other packages' own labels (the snapshot vault has one); the secret DEK
// methods above keep the secrets' label.
func (r *Root) WrapBytes(info, plain []byte) ([]byte, error) {
	return hybridkem.Seal(r.PublicKey(), info, plain)
}

// UnwrapBytes opens a WrapBytes envelope under the same info.
func (r *Root) UnwrapBytes(info, wrapped []byte) ([]byte, error) {
	return hybridkem.Open(r.sk, info, wrapped)
}
