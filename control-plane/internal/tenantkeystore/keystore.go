// Package tenantkeystore stores the tenant's 32-byte Ed25519 wallet seed
// encrypted under a passphrase (ADR-062 §3.2, Open question 2): the key is
// derived with Argon2id, and the seed is sealed with AES-256-GCM. The KDF
// parameters and the salt and nonce are stored beside the ciphertext, so a
// keystore can be opened on any machine with the passphrase.
//
// This is password-based symmetric encryption of the tenant's own seed, at
// rest, on the tenant's machine. It is not a key encapsulation: no KEM
// (X25519, ML-KEM or hybrid) is involved, and the seed is never sent to one.
// The ADR-050 §2 hybrid-KEM rule covers transport and recipient encryption
// (for example the envelope to a provider), not this local keystore. The
// at-rest choice is decided in ADR-062 §3.2 and the tenant secrets root in
// ADR-051.
//
// Nothing in this package prints, logs or includes in an error the seed or
// the passphrase.
package tenantkeystore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const (
	// SeedLen is the length of an Ed25519 seed, the only payload sealed.
	SeedLen = 32

	formatName    = "openinfra-tenant-keystore"
	formatVersion = 1
	kdfName       = "argon2id"
	cipherName    = "aes-256-gcm"

	saltLen  = 16
	nonceLen = 12
	keyLen   = 32

	// Argon2id cost, RFC 9106's second recommended profile (64 MiB, t=3, p=4).
	argonTime    uint32 = 3
	argonMemKiB  uint32 = 64 * 1024
	argonThreads uint8  = 4

	// Bounds checked on Open, so a hostile keystore cannot make the CLI
	// allocate gigabytes or spin for minutes before it fails.
	maxArgonTime    uint32 = 10
	maxArgonMemKiB  uint32 = 1024 * 1024
	maxArgonThreads uint8  = 16
)

// aad binds the ciphertext to this format and version.
var aad = []byte("openinfra-tenant-keystore/v1")

// ErrWrongPassphrase is returned when the keystore does not authenticate
// under the given passphrase (or the file was altered).
var ErrWrongPassphrase = errors.New("wrong passphrase or corrupted keystore")

type file struct {
	Format     string    `json:"format"`
	Version    int       `json:"version"`
	KDF        kdfParams `json:"kdf"`
	Cipher     string    `json:"cipher"`
	Nonce      string    `json:"nonce"`
	Ciphertext string    `json:"ciphertext"`
}

type kdfParams struct {
	Name    string `json:"name"`
	Time    uint32 `json:"time"`
	MemKiB  uint32 `json:"memory_kib"`
	Threads uint8  `json:"threads"`
	Salt    string `json:"salt"`
}

// IsEncrypted reports whether blob is a keystore file (as opposed to a raw
// plaintext seed). It does not authenticate anything.
func IsEncrypted(blob []byte) bool {
	var f file
	return json.Unmarshal(blob, &f) == nil && f.Format == formatName
}

// Seal encrypts seed under passphrase and returns the keystore file bytes.
func Seal(seed, passphrase []byte) ([]byte, error) {
	if len(seed) != SeedLen {
		return nil, fmt.Errorf("seed must be %d bytes", SeedLen)
	}
	if len(passphrase) == 0 {
		return nil, errors.New("the passphrase must not be empty")
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("random salt: %w", err)
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("random nonce: %w", err)
	}
	key := argon2.IDKey(passphrase, salt, argonTime, argonMemKiB, argonThreads, keyLen)
	defer zero(key)
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, seed, aad)
	out := file{
		Format:  formatName,
		Version: formatVersion,
		KDF: kdfParams{
			Name:    kdfName,
			Time:    argonTime,
			MemKiB:  argonMemKiB,
			Threads: argonThreads,
			Salt:    hex.EncodeToString(salt),
		},
		Cipher:     cipherName,
		Nonce:      hex.EncodeToString(nonce),
		Ciphertext: hex.EncodeToString(ct),
	}
	return json.MarshalIndent(out, "", "  ")
}

// Open decrypts a keystore file with passphrase and returns the seed.
// The caller should zero the returned slice when done with it.
func Open(blob, passphrase []byte) ([]byte, error) {
	var f file
	if err := json.Unmarshal(blob, &f); err != nil || f.Format != formatName {
		return nil, errors.New("not a tenant keystore file")
	}
	if f.Version != formatVersion {
		return nil, fmt.Errorf("unsupported keystore version %d", f.Version)
	}
	if f.Cipher != cipherName || f.KDF.Name != kdfName {
		return nil, errors.New("unsupported keystore cipher or KDF")
	}
	if f.KDF.Time < 1 || f.KDF.Time > maxArgonTime ||
		f.KDF.MemKiB < 8 || f.KDF.MemKiB > maxArgonMemKiB ||
		f.KDF.Threads < 1 || f.KDF.Threads > maxArgonThreads {
		return nil, errors.New("keystore KDF parameters are out of bounds")
	}
	salt, err := hex.DecodeString(f.KDF.Salt)
	if err != nil || len(salt) < 8 {
		return nil, errors.New("keystore salt is malformed")
	}
	nonce, err := hex.DecodeString(f.Nonce)
	if err != nil || len(nonce) != nonceLen {
		return nil, errors.New("keystore nonce is malformed")
	}
	ct, err := hex.DecodeString(f.Ciphertext)
	if err != nil || len(ct) == 0 {
		return nil, errors.New("keystore ciphertext is malformed")
	}
	if len(passphrase) == 0 {
		return nil, ErrWrongPassphrase
	}
	key := argon2.IDKey(passphrase, salt, f.KDF.Time, f.KDF.MemKiB, f.KDF.Threads, keyLen)
	defer zero(key)
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	seed, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	if len(seed) != SeedLen {
		zero(seed)
		return nil, errors.New("keystore does not contain a 32-byte seed")
	}
	return seed, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	return gcm, nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
